/*
 *  ovpn-dco-win OpenVPN protocol accelerator for Windows
 *
 *  Copyright (C) 2020-2021 OpenVPN Inc <sales@openvpn.net>
 *  Copyright (C) 2023 Rubicon Communications LLC (Netgate)
 *
 *  Author:	Lev Stipakov <lev@openvpn.net>
 *
 *  This program is free software; you can redistribute it and/or modify
 *  it under the terms of the GNU General Public License version 2
 *  as published by the Free Software Foundation.
 *
 *  This program is distributed in the hope that it will be useful,
 *  but WITHOUT ANY WARRANTY; without even the implied warranty of
 *  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 *  GNU General Public License for more details.
 *
 *  You should have received a copy of the GNU General Public License along
 *  with this program; if not, write to the Free Software Foundation, Inc.,
 *  51 Franklin Street, Fifth Floor, Boston, MA 02110-1301 USA.
 */

#include <ntifs.h>

#include "trace.h"
#include "peer.h"
#include "peerstats.h"
#include "timer.h"
#include "socket.h"

// context for the per-peer cleanup work item (see OvpnPeerCtxFree)
typedef struct _OVPN_PEER_CLEANUP_CONTEXT {
    OvpnPeerContext* Peer;
} OVPN_PEER_CLEANUP_CONTEXT, * POVPN_PEER_CLEANUP_CONTEXT;

WDF_DECLARE_CONTEXT_TYPE_WITH_NAME(OVPN_PEER_CLEANUP_CONTEXT, OvpnGetPeerCleanupContext);

EVT_WDF_WORKITEM OvpnPeerCleanupWorkItem;

_Use_decl_annotations_
OvpnPeerContext*
OvpnPeerCtxAlloc(WDFDEVICE device)
{
    OvpnPeerContext* peer = (OvpnPeerContext*)ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(OvpnPeerContext), 'ovpn');
    if (peer == NULL) {
        return NULL;
    }

    RtlZeroMemory(peer, sizeof(OvpnPeerContext));
    peer->RxLock = 0;
    peer->TxLock = 0;
    InitializeListHead(&peer->ListEntry);
    peer->RxProcessor = MAXULONG;
    peer->RxId = -1;
    peer->TxId = -1;
    InterlockedIncrement(&peer->RefCounter);

    // Pre-create the work item OvpnPeerCtxFree() uses to defer teardown to
    // PASSIVE_LEVEL: WdfWorkItemCreate() cannot run at DISPATCH, so it must
    // exist up front. Parented to the device so it outlives the peer it frees.
    WDF_OBJECT_ATTRIBUTES attributes;
    WDF_OBJECT_ATTRIBUTES_INIT_CONTEXT_TYPE(&attributes, OVPN_PEER_CLEANUP_CONTEXT);
    attributes.ParentObject = device;

    WDF_WORKITEM_CONFIG workItemConfig;
    WDF_WORKITEM_CONFIG_INIT(&workItemConfig, OvpnPeerCleanupWorkItem);

    if (!NT_SUCCESS(WdfWorkItemCreate(&workItemConfig, &attributes, &peer->CleanupWorkItem))) {
        ExFreePoolWithTag(peer, 'ovpn');
        return NULL;
    }

    return peer;
}

_Use_decl_annotations_
VOID
OvpnPeerCtxRelease(OvpnPeerContext* peer)
{
    // an underflow must leak the peer rather than free it twice
    auto refCounter = InterlockedDecrement(&peer->RefCounter);
    NT_ASSERT(refCounter >= 0);

    if (refCounter == 0) {
        auto peerId = peer->PeerId;
        OvpnPeerCtxFree(peer);
        LOG_INFO("Peer freed", TraceLoggingValue(peerId, "peer-id"));
    }
}

// Actual teardown of a peer. Must run at PASSIVE_LEVEL so the keepalive timer
// can be stopped synchronously: WdfTimerStop(timer, TRUE) waits for a tick that
// may be running on another core to finish before we free the peer it derefs.
_IRQL_requires_(PASSIVE_LEVEL)
static VOID
OvpnPeerCtxFreeAtPassive(OvpnPeerContext* peer)
{
    NT_ASSERT(KeGetCurrentIrql() == PASSIVE_LEVEL);

    // Detach the timer while holding the lock to prevent new callbacks
    KIRQL irql;
    irql = ExAcquireSpinLockExclusive(&peer->TxLock);
    WDFTIMER timer = peer->Timer;
    peer->Timer = WDF_NO_HANDLE;
    ExReleaseSpinLockExclusive(&peer->TxLock, irql);

    // Stop the timer outside the lock and wait: this drains any tick already
    // running on another core, so no callback can deref the peer after we free it
    if (timer != WDF_NO_HANDLE) {
        WdfTimerStop(timer, TRUE);
        WdfObjectDelete(timer);
    }

    // Crypto context can be safely cleaned up after the timer is gone
    OvpnCryptoUninit(&peer->CryptoContext);

    // the socket it sent over: the last peer to let go closes it
    OvpnSocketRelease(peer->Socket);

    WDFWORKITEM cleanupWorkItem = peer->CleanupWorkItem;

    ExFreePoolWithTag(peer, 'ovpn');

    if (cleanupWorkItem != WDF_NO_HANDLE) {
        WdfObjectDelete(cleanupWorkItem);
    }
}

_Use_decl_annotations_
VOID
OvpnPeerCleanupWorkItem(WDFWORKITEM workItem)
{
    OvpnPeerCtxFreeAtPassive(OvpnGetPeerCleanupContext(workItem)->Peer);
}

_Use_decl_annotations_
VOID
OvpnPeerCtxFree(OvpnPeerContext* peer)
{
    // The keepalive timer holds a raw pointer to this peer and its tick runs at
    // DISPATCH_LEVEL. If we are already at PASSIVE_LEVEL we can stop the timer
    // synchronously and free right here. At DISPATCH_LEVEL we must not:
    // WdfTimerStop(timer, TRUE) cannot wait at DISPATCH, and would self-deadlock
    // when the last reference is dropped from inside the timer's own callback
    // (the keepalive-timeout self-delete). Defer the free to a PASSIVE work item.
    if (KeGetCurrentIrql() == PASSIVE_LEVEL) {
        OvpnPeerCtxFreeAtPassive(peer);
        return;
    }

    // Defer to the work item, which frees at PASSIVE_LEVEL. It is created in
    // OvpnPeerCtxAlloc(), which fails the allocation if it cannot be created, so
    // a live peer always has one.
    OvpnGetPeerCleanupContext(peer->CleanupWorkItem)->Peer = peer;
    WdfWorkItemEnqueue(peer->CleanupWorkItem);
}

_Use_decl_annotations_
PVOID
OvpnPeerAllocateRoutine(RTL_GENERIC_TABLE* table, CLONG size)
{
    UNREFERENCED_PARAMETER(table);

    return ExAllocatePool2(POOL_FLAG_NON_PAGED, size, 'ovpn');
}

_Use_decl_annotations_
VOID
OvpnPeerFreeRoutine(RTL_GENERIC_TABLE* table, PVOID buffer)
{
    UNREFERENCED_PARAMETER(table);

    ExFreePoolWithTag(buffer, 'ovpn');
}

RTL_GENERIC_COMPARE_RESULTS
OvpnPeerCompareByPeerIdRoutine(RTL_GENERIC_TABLE* table, PVOID first, PVOID second)
{
    UNREFERENCED_PARAMETER(table);

    OvpnPeerContext* peer1 = *(OvpnPeerContext**)first;
    OvpnPeerContext* peer2 = *(OvpnPeerContext**)second;

    if (peer1->PeerId == peer2->PeerId)
        return GenericEqual;
    else if (peer1->PeerId < peer2->PeerId)
        return GenericLessThan;
    else
        return GenericGreaterThan;
}

RTL_GENERIC_COMPARE_RESULTS
OvpnPeerCompareByRxIdRoutine(RTL_GENERIC_TABLE* table, PVOID first, PVOID second)
{
    UNREFERENCED_PARAMETER(table);

    OvpnPeerContext* peer1 = *(OvpnPeerContext**)first;
    OvpnPeerContext* peer2 = *(OvpnPeerContext**)second;

    // peer ids are the socket's: two servers may hand out the same one
    if (peer1->Socket != peer2->Socket)
        return ((ULONG_PTR)peer1->Socket < (ULONG_PTR)peer2->Socket) ? GenericLessThan : GenericGreaterThan;

    if (peer1->RxId == peer2->RxId)
        return GenericEqual;
    else if (peer1->RxId < peer2->RxId)
        return GenericLessThan;
    else
        return GenericGreaterThan;
}

RTL_GENERIC_COMPARE_RESULTS
OvpnPeerCompareByVPN4Routine(RTL_GENERIC_TABLE* table, PVOID first, PVOID second)
{
    UNREFERENCED_PARAMETER(table);

    OvpnPeerContext* peer1 = *(OvpnPeerContext**)first;
    OvpnPeerContext* peer2 = *(OvpnPeerContext**)second;

    int n = memcmp(&peer1->VpnAddrs.IPv4, &peer2->VpnAddrs.IPv4, sizeof(IN_ADDR));
    if (n == 0)
        return GenericEqual;
    else if (n < 0)
        return GenericLessThan;
    else
        return GenericGreaterThan;
}

RTL_GENERIC_COMPARE_RESULTS
OvpnPeerCompareByVPN6Routine(RTL_GENERIC_TABLE* table, PVOID first, PVOID second)
{
    UNREFERENCED_PARAMETER(table);

    OvpnPeerContext* peer1 = *(OvpnPeerContext**)first;
    OvpnPeerContext* peer2 = *(OvpnPeerContext**)second;

    int n = memcmp(&peer1->VpnAddrs.IPv6, &peer2->VpnAddrs.IPv6, sizeof(IN6_ADDR));
    if (n == 0)
        return GenericEqual;
    else if (n < 0)
        return GenericLessThan;
    else
        return GenericGreaterThan;
}

RTL_GENERIC_COMPARE_RESULTS
OvpnPeerCompareByTransportRoutine(RTL_GENERIC_TABLE* table, PVOID first, PVOID second)
{
    UNREFERENCED_PARAMETER(table);

    OvpnPeerContext* peer1 = *(OvpnPeerContext**)first;
    OvpnPeerContext* peer2 = *(OvpnPeerContext**)second;

    // so are addresses: one remote may reach us on two sockets
    if (peer1->Socket != peer2->Socket)
        return ((ULONG_PTR)peer1->Socket < (ULONG_PTR)peer2->Socket) ? GenericLessThan : GenericGreaterThan;

    USHORT af1 = peer1->TransportAddrs.Remote.IPv4.sin_family;
    USHORT af2 = peer2->TransportAddrs.Remote.IPv4.sin_family;

    // Compare address families first (AF_INET < AF_INET6)
    if (af1 != af2)
        return (af1 < af2) ? GenericLessThan : GenericGreaterThan;

    if (af1 == AF_INET) {
        const SOCKADDR_IN* a = &peer1->TransportAddrs.Remote.IPv4;
        const SOCKADDR_IN* b = &peer2->TransportAddrs.Remote.IPv4;

        if (a->sin_addr.S_un.S_addr != b->sin_addr.S_un.S_addr)
            return (a->sin_addr.S_un.S_addr < b->sin_addr.S_un.S_addr) ? GenericLessThan : GenericGreaterThan;

        if (a->sin_port != b->sin_port)
            return (a->sin_port < b->sin_port) ? GenericLessThan : GenericGreaterThan;

        return GenericEqual;
    }
    else {
        const SOCKADDR_IN6* a = &peer1->TransportAddrs.Remote.IPv6;
        const SOCKADDR_IN6* b = &peer2->TransportAddrs.Remote.IPv6;

        int cmp = memcmp(&a->sin6_addr, &b->sin6_addr, sizeof(IN6_ADDR));
        if (cmp != 0)
            return (cmp < 0) ? GenericLessThan : GenericGreaterThan;

        if (a->sin6_port != b->sin6_port)
            return (a->sin6_port < b->sin6_port) ?  GenericLessThan : GenericGreaterThan;

        return GenericEqual;
    }
}

_Use_decl_annotations_
NTSTATUS
OvpnAddPeerToTable(POVPN_DEVICE device, RTL_GENERIC_TABLE* table, OvpnPeerContext* peer)
{
    NTSTATUS status;
    BOOLEAN newElem;

    auto irql = ExAcquireSpinLockExclusive(&device->SpinLock);

    PVOID elem = RtlInsertElementGenericTable(table, (PVOID)&peer, sizeof(OvpnPeerContext*), &newElem);

    if (newElem) {
        status = STATUS_SUCCESS;
        InterlockedIncrement(&peer->RefCounter);
    }
    else if (elem != NULL) {
        // another peer has this key: the same address or VPN IP
        LOG_ERROR("Peer key already in use", TraceLoggingValue(peer->PeerId, "peer-id"));
        status = STATUS_OBJECTID_EXISTS;
    }
    else {
        LOG_ERROR("Unable to add new peer");
        status = STATUS_NO_MEMORY;
    }

    ExReleaseSpinLockExclusive(&device->SpinLock, irql);

    return status;
}

_Use_decl_annotations_
VOID
OvpnCleanupPeerTable(POVPN_DEVICE device, RTL_GENERIC_TABLE* peers)
{
    // Unlinked under the lock, released outside it. Releasing under the lock would be
    // at DISPATCH_LEVEL, where a peer's free - and the socket reference it holds - is
    // deferred to a work item, leaving the transport open past the end of the teardown.
    //
    // It ends because the table only shrinks: teardown is the only writer, with ioctls
    // dispatched one at a time to a single handle.
    for (;;) {
        auto irql = ExAcquireSpinLockExclusive(&device->SpinLock);

        PVOID ptr = RtlIsGenericTableEmpty(peers) ? nullptr : RtlGetElementGenericTable(peers, 0);
        if (ptr == nullptr) {
            ExReleaseSpinLockExclusive(&device->SpinLock, irql);
            break;
        }

        OvpnPeerContext* peer = *(OvpnPeerContext**)ptr;
        RtlDeleteElementGenericTable(peers, ptr);

        ExReleaseSpinLockExclusive(&device->SpinLock, irql);

        OvpnPeerCtxRelease(peer);
    }
}

_Use_decl_annotations_
OvpnPeerContext*
OvpnGetFirstPeer(POVPN_DEVICE device)
{
    auto irql = ExAcquireSpinLockShared(&device->SpinLock);

    OvpnPeerContext** ptr = (OvpnPeerContext**)RtlGetElementGenericTable(&device->Peers, 0);
    OvpnPeerContext* peer = ptr ? (OvpnPeerContext*)*ptr : nullptr;

    if (peer != nullptr) {
        InterlockedIncrement(&peer->RefCounter);
    }

    ExReleaseSpinLockShared(&device->SpinLock, irql);

    return peer;
}

_Use_decl_annotations_
OvpnPeerContext*
OvpnFindPeer(POVPN_DEVICE device, INT32 PeerId, BOOLEAN dpc)
{
    OvpnPeerContext* peer = nullptr;
    OvpnPeerContext** ptr = nullptr;

    KIRQL kirql = OvpnAcquireSpinLock(dpc, &device->SpinLock, FALSE);

    if (device->Mode == OVPN_MODE_P2P) {
        ptr = (OvpnPeerContext**)RtlGetElementGenericTable(&device->Peers, 0);
    }
    else {
        OvpnPeerContext p{};
        p.PeerId = PeerId;

        auto* pp = &p;
        ptr = (OvpnPeerContext**)RtlLookupElementGenericTable(&device->Peers, &pp);
    }

    peer = ptr ? (OvpnPeerContext*)*ptr : nullptr;

    if (peer) {
        InterlockedIncrement(&peer->RefCounter);
    }

    OvpnReleaseSpinLock(dpc, kirql, &device->SpinLock, FALSE);

    return peer;
}

_Use_decl_annotations_
OvpnPeerContext*
OvpnFindPeerByRxId(POVPN_DEVICE device, const OvpnSocket* sock, INT32 rxId, BOOLEAN dpc)
{
    // a client has the one peer, whatever id the packet carries
    if (device->Mode == OVPN_MODE_P2P) {
        return OvpnFindPeer(device, rxId, dpc);
    }

    OvpnPeerContext* peer = nullptr;

    KIRQL kirql = OvpnAcquireSpinLock(dpc, &device->SpinLock, FALSE);

    OvpnPeerContext p{};
    p.Socket = const_cast<OvpnSocket*>(sock);
    p.RxId = rxId;
    auto* pp = &p;
    auto** ptr = (OvpnPeerContext**)RtlLookupElementGenericTable(&device->PeersByRxId, &pp);

    peer = ptr ? *ptr : nullptr;
    if (peer) {
        InterlockedIncrement(&peer->RefCounter);
    }

    OvpnReleaseSpinLock(dpc, kirql, &device->SpinLock, FALSE);

    return peer;
}

_Use_decl_annotations_
OvpnPeerContext*
OvpnFindPeerVPN4(POVPN_DEVICE device, IN_ADDR addr, BOOLEAN dpc)
{
    OvpnPeerContext* peer = nullptr;
    OvpnPeerContext** ptr = nullptr;

    KIRQL kirql = OvpnAcquireSpinLock(dpc, &device->SpinLock, FALSE);

    if (device->Mode == OVPN_MODE_P2P) {
        ptr = (OvpnPeerContext**)RtlGetElementGenericTable(&device->Peers, 0);
    }
    else {
        OvpnPeerContext p{};
        p.VpnAddrs.IPv4 = addr;

        auto* pp = &p;
        ptr = (OvpnPeerContext**)RtlLookupElementGenericTable(&device->PeersByVpn4, &pp);
    }

    peer = ptr ? (OvpnPeerContext*)*ptr : nullptr;
    if (peer) {
        InterlockedIncrement(&peer->RefCounter);
    }

    OvpnReleaseSpinLock(dpc, kirql, &device->SpinLock, FALSE);

    return peer;
}

_Use_decl_annotations_
OvpnPeerContext*
OvpnFindPeerVPN6(POVPN_DEVICE device, IN6_ADDR addr, BOOLEAN dpc)
{
    OvpnPeerContext* peer = nullptr;
    OvpnPeerContext** ptr = nullptr;

    KIRQL kirql = OvpnAcquireSpinLock(dpc, &device->SpinLock, FALSE);

    if (device->Mode == OVPN_MODE_P2P) {
        ptr = (OvpnPeerContext**)RtlGetElementGenericTable(&device->Peers, 0);
    }
    else {
        OvpnPeerContext p{};
        p.VpnAddrs.IPv6 = addr;

        auto* pp = &p;
        ptr = (OvpnPeerContext**)RtlLookupElementGenericTable(&device->PeersByVpn6, &pp);
    }

    peer = ptr ? (OvpnPeerContext*)*ptr : nullptr;
    if (peer) {
        InterlockedIncrement(&peer->RefCounter);
    }

    OvpnReleaseSpinLock(dpc, kirql, &device->SpinLock, FALSE);

    return peer;
}

_Use_decl_annotations_
OvpnPeerContext*
OvpnFindPeerTransport(POVPN_DEVICE device, const OvpnSocket* sock, PSOCKADDR sa, BOOLEAN dpc)
{
    if ((sa->sa_family != AF_INET) && (sa->sa_family != AF_INET6))
        return nullptr;

    OvpnPeerContext* peer = nullptr;
    OvpnPeerContext** ptr = nullptr;

    KIRQL kirql = OvpnAcquireSpinLock(dpc, &device->SpinLock, FALSE);

    if (device->Mode == OVPN_MODE_P2P) {
        ptr = (OvpnPeerContext**)RtlGetElementGenericTable(&device->Peers, 0);
    }
    else {
        OvpnPeerContext p{};
        p.Socket = const_cast<OvpnSocket*>(sock);
        if (sa->sa_family == AF_INET)
            RtlCopyMemory(&p.TransportAddrs.Remote.IPv4, sa, sizeof(SOCKADDR_IN));
        else
            RtlCopyMemory(&p.TransportAddrs.Remote.IPv6, sa, sizeof(SOCKADDR_IN6));

        auto* pp = &p;
        ptr = (OvpnPeerContext**)RtlLookupElementGenericTable(&device->PeersByTransport, &pp);
    }

    peer = ptr ? (OvpnPeerContext*)*ptr : nullptr;
    if (peer) {
        InterlockedIncrement(&peer->RefCounter);
    }

    OvpnReleaseSpinLock(dpc, kirql, &device->SpinLock, FALSE);

    return peer;
}

VOID
OvpnDeletePeerFromTable(POVPN_DEVICE device, RTL_GENERIC_TABLE* table, OvpnPeerContext* peer, char* tableName)
{
    OvpnPeerContext* cleanupPeer = nullptr;
    auto peerId = peer->PeerId;
    auto pp = &peer;

    auto kirql = ExAcquireSpinLockExclusive(&device->SpinLock);

    // the tables are keyed by address, not by identity - a colliding key
    // resolves to another peer, whose entry we must not delete
    auto** ptr = (OvpnPeerContext**)RtlLookupElementGenericTable(table, pp);
    if ((ptr != nullptr) && (*ptr == peer) && RtlDeleteElementGenericTable(table, pp)) {
        LOG_INFO("Peer deleted from the table", TraceLoggingValue(tableName, "table"), TraceLoggingValue(peerId, "peer-id"));
        cleanupPeer = peer;
    }
    else {
        LOG_INFO("Peer not found", TraceLoggingValue(tableName, "table"), TraceLoggingValue(peerId, "peer-id"));
    }
    ExReleaseSpinLockExclusive(&device->SpinLock, kirql);

    // perform deferred release outside of the lock
    if (cleanupPeer) {
        OvpnPeerCtxRelease(cleanupPeer);
    }
}

static
VOID
OvpnPeerZeroStats(POVPN_STATS stats)
{
    InterlockedExchange(&stats->LostInControlPackets, 0);
    InterlockedExchange(&stats->LostInDataPackets, 0);
    InterlockedExchange(&stats->LostOutControlPackets, 0);
    InterlockedExchange(&stats->LostOutDataPackets, 0);
    InterlockedExchange(&stats->ReceivedControlPackets, 0);
    InterlockedExchange(&stats->ReceivedDataPackets, 0);
    InterlockedExchange(&stats->SentControlPackets, 0);
    InterlockedExchange(&stats->SentDataPackets, 0);
    InterlockedExchange64(&stats->TransportBytesReceived, 0);
    InterlockedExchange64(&stats->TransportBytesSent, 0);
    InterlockedExchange64(&stats->TunBytesReceived, 0);
    InterlockedExchange64(&stats->TunBytesSent, 0);
}

_Use_decl_annotations_
NTSTATUS
OvpnPeerNew(POVPN_DEVICE device, WDFREQUEST request)
{
    LOG_ENTER();

    POVPN_NEW_PEER peer = NULL;
    NTSTATUS status;

    auto peerCtx = OvpnGetFirstPeer(device);
    if (peerCtx != nullptr) {
        LOG_WARN("Peer already added, deleting existing peer");

        GOTO_IF_NOT_NT_SUCCESS(done, status, OvpnPeerDelete(device, 0, OVPN_DEL_PEER_REASON_USERSPACE, FALSE));
        OvpnPeerCtxRelease(peerCtx);
        peerCtx = nullptr;
    }

    GOTO_IF_NOT_NT_SUCCESS(done, status, WdfRequestRetrieveInputBuffer(request, sizeof(OVPN_NEW_PEER), (PVOID*)&peer, nullptr));

    if ((peer->Local.Addr4.sin_family != AF_INET) && (peer->Local.Addr4.sin_family != AF_INET6))
    {
        status = STATUS_INVALID_DEVICE_REQUEST;
        LOG_ERROR("Unknown address family in peer->Local", TraceLoggingValue(peer->Local.Addr4.sin_family, "AF"));
        goto done;
    }

    if ((peer->Remote.Addr4.sin_family != AF_INET) && (peer->Remote.Addr4.sin_family != AF_INET6))
    {
        status = STATUS_INVALID_DEVICE_REQUEST;
        LOG_ERROR("Unknown address family in peer->Remote", TraceLoggingValue(peer->Remote.Addr4.sin_family, "AF"));
        goto done;
    }

    if ((peer->Proto != OVPN_PROTO_UDP) && (peer->Proto != OVPN_PROTO_TCP))
    {
        status = STATUS_INVALID_DEVICE_REQUEST;
        LOG_ERROR("Unknown protocol in peer->Proto", TraceLoggingValue((int)peer->Proto, "Proto"));
        goto done;
    }

    OvpnSocket* socket = NULL;
    BOOLEAN proto_tcp = peer->Proto == OVPN_PROTO_TCP;
    SIZE_T remoteAddrSize = peer->Remote.Addr4.sin_family == AF_INET ? sizeof(peer->Remote.Addr4) : sizeof(peer->Remote.Addr6);

    peerCtx = OvpnPeerCtxAlloc(device->WdfDevice);
    if (peerCtx == NULL) {
        status = STATUS_NO_MEMORY;
        goto done;
    }

    // assign remote transport address
    if (peer->Remote.Addr4.sin_family == AF_INET) {
        peerCtx->TransportAddrs.Remote.IPv4 = peer->Remote.Addr4;
    }
    else {
        peerCtx->TransportAddrs.Remote.IPv6 = peer->Remote.Addr6;
    }

    GOTO_IF_NOT_NT_SUCCESS(done, status, OvpnSocketCreate(device, 0, peer->Local.Addr4.sin_family,
        proto_tcp, (PSOCKADDR)&peer->Local, (PSOCKADDR)&peer->Remote, remoteAddrSize, TRUE, &socket));

    // The peer takes the reference the socket was created with and holds it for as
    // long as it lives, so a failure below closes the socket along with the peer.
    peerCtx->Socket = socket;

    GOTO_IF_NOT_NT_SUCCESS(done, status, OvpnAddPeerToTable(device, &device->Peers, peerCtx));

    // Make it the session's socket, which lets go of the one the session had. On the
    // P2P re-add path the old peer is deleted above, so that is usually the last
    // reference and the old socket closes here.
    OvpnSocketPublish(device, socket);

    OvpnPeerZeroStats(&device->Stats);

    GOTO_IF_NOT_NT_SUCCESS(done, status, OvpnTimerCreate(device->WdfDevice, peerCtx, &peerCtx->Timer));

    if (proto_tcp) {
        // start async connect, which takes the request over
        status = OvpnSocketTcpConnect(socket, (PSOCKADDR)&peer->Remote, request);
    }

done:
    if (peerCtx != nullptr) {
        OvpnPeerCtxRelease(peerCtx);
    }

    LOG_EXIT();

    return status;
}

// Adds a server's peer that sends over the socket with this id, with these peer ids on the wire.
_Must_inspect_result_
_IRQL_requires_(PASSIVE_LEVEL)
static
NTSTATUS
OvpnMPPeerAdd(_In_ POVPN_DEVICE device, _In_ const OVPN_MP_NEW_PEER* peer, ULONG socketId, INT32 rxId, INT32 txId)
{
    LOG_ENTER();

    const struct in6_addr ovpn_in6addr_any = { { 0 } };

    NTSTATUS status = STATUS_SUCCESS;

    OvpnPeerContext* peerCtx = nullptr;

    // check if we already have a peer with the same peer-id
    peerCtx = OvpnFindPeer(device, peer->PeerId, FALSE);
    if (peerCtx != nullptr) {
        status = STATUS_OBJECTID_EXISTS;
        goto done;
    }

    // ensure local/remote address is AF_INET or AF_INET6
    if ((peer->Local.Addr4.sin_family != AF_INET) && (peer->Local.Addr4.sin_family != AF_INET6))
    {
        status = STATUS_INVALID_DEVICE_REQUEST;
        LOG_ERROR("Unknown address family in peer->Local", TraceLoggingValue(peer->Local.Addr4.sin_family, "AF"));
        goto done;
    }
    if ((peer->Remote.Addr4.sin_family != AF_INET) && (peer->Remote.Addr4.sin_family != AF_INET6))
    {
        status = STATUS_INVALID_DEVICE_REQUEST;
        LOG_ERROR("Unknown address family in peer->Remote", TraceLoggingValue(peer->Remote.Addr4.sin_family, "AF"));
        goto done;
    }

    // allocate peer
    peerCtx = OvpnPeerCtxAlloc(device->WdfDevice);
    if (peerCtx == NULL) {
        status = STATUS_NO_MEMORY;
        goto done;
    }

    // the socket it sends over, held for as long as the peer lives
    peerCtx->Socket = OvpnSocketGetById(device, socketId);
    if (peerCtx->Socket == NULL) {
        status = (socketId == 0) ? STATUS_INVALID_DEVICE_STATE : STATUS_INVALID_PARAMETER;
        LOG_ERROR("No such socket", TraceLoggingValue(socketId, "id"));
        goto done;
    }

    // a packet arriving on the socket must name one peer
    {
        OvpnPeerContext* other = OvpnFindPeerByRxId(device, peerCtx->Socket, rxId, FALSE);
        if (other != nullptr) {
            LOG_ERROR("Rx id in use on this socket", TraceLoggingValue(rxId, "rx-id"), TraceLoggingValue(other->PeerId, "peer-id"));
            OvpnPeerCtxRelease(other);
            status = STATUS_OBJECTID_EXISTS;
            goto done;
        }
    }

    // assign remote transport address, in the form the socket sends to and receives from
    SOCKADDR_IN6 mapped;
    PSOCKADDR remote = OvpnSocketSendAddr(peerCtx->Socket, (PSOCKADDR)&peer->Remote, &mapped);
    auto ipv4 = remote->sa_family == AF_INET;
    if (ipv4) {
        peerCtx->TransportAddrs.Remote.IPv4 = *(SOCKADDR_IN*)remote;
    }
    else {
        peerCtx->TransportAddrs.Remote.IPv6 = *(SOCKADDR_IN6*)remote;
    }

    peerCtx->VpnAddrs.IPv4 = peer->VpnAddr4;
    peerCtx->VpnAddrs.IPv6 = peer->VpnAddr6;

    peerCtx->PeerId = peer->PeerId;
    peerCtx->RxId = rxId;
    peerCtx->TxId = txId;

    // until it is heard, send from the local address the caller named, if any
    if (peerCtx->Socket->MultiSocket) {
        OvpnLocalAddrFromSockaddr((const SOCKADDR*)&peer->Local, &peerCtx->Local);
    }

    // create peer-specific timer
    GOTO_IF_NOT_NT_SUCCESS(done, status, OvpnTimerCreate(device->WdfDevice, peerCtx, &peerCtx->Timer));

    // a peer indexed by peer-id but missing from a secondary table is still
    // reachable and unsafe to delete, so insert into all tables or none
    GOTO_IF_NOT_NT_SUCCESS(done, status, OvpnAddPeerToTable(device, &device->Peers, peerCtx));
    GOTO_IF_NOT_NT_SUCCESS(rollback, status, OvpnAddPeerToTable(device, &device->PeersByRxId, peerCtx));

    if (peer->VpnAddr4.S_un.S_addr != INADDR_ANY) {
        GOTO_IF_NOT_NT_SUCCESS(rollback, status, OvpnAddPeerToTable(device, &device->PeersByVpn4, peerCtx));
    }

    if (RtlCompareMemory(&peer->VpnAddr6, &ovpn_in6addr_any, sizeof(IN6_ADDR)) != sizeof(IN6_ADDR)) {
        GOTO_IF_NOT_NT_SUCCESS(rollback, status, OvpnAddPeerToTable(device, &device->PeersByVpn6, peerCtx));
    }

    GOTO_IF_NOT_NT_SUCCESS(rollback, status, OvpnAddPeerToTable(device, &device->PeersByTransport, peerCtx));

    if (ipv4) {
        LOG_INFO("Peer added", TraceLoggingValue(peer->PeerId, "peer-id"),
            TraceLoggingIPv4Address(peer->Remote.Addr4.sin_addr.S_un.S_addr, "IPv4"),
            TraceLoggingIPv4Address(peer->VpnAddr4.S_un.S_addr, "VPN IPv4"),
            TraceLoggingIPv6Address(&peer->VpnAddr6, "VPN IPv6"));
    }
    else {
        LOG_INFO("Peer added", TraceLoggingValue(peer->PeerId, "peer-id"),
            TraceLoggingIPv6Address(&peerCtx->TransportAddrs.Remote.IPv6.sin6_addr, "IPv6"),
            TraceLoggingIPv4Address(peer->VpnAddr4.S_un.S_addr, "VPN IPv4"),
            TraceLoggingIPv6Address(&peer->VpnAddr6, "VPN IPv6"));
    }

    goto done;

rollback:
    // tables the peer never entered report it as not found
    OvpnDeletePeerFromTable(device, &device->PeersByTransport, peerCtx, "transport");
    OvpnDeletePeerFromTable(device, &device->PeersByVpn6, peerCtx, "vpn6");
    OvpnDeletePeerFromTable(device, &device->PeersByVpn4, peerCtx, "vpn4");
    OvpnDeletePeerFromTable(device, &device->PeersByRxId, peerCtx, "rx-id");
    OvpnDeletePeerFromTable(device, &device->Peers, peerCtx, "peers");

done:
    if (peerCtx != nullptr) {
        OvpnPeerCtxRelease(peerCtx);
    }

    LOG_EXIT();

    return status;
}

_Use_decl_annotations_
NTSTATUS
OvpnMPPeerNew(POVPN_DEVICE device, WDFREQUEST request)
{
    POVPN_MP_NEW_PEER peer;
    NTSTATUS status = WdfRequestRetrieveInputBuffer(request, sizeof(OVPN_MP_NEW_PEER), (PVOID*)&peer, nullptr);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    // the first socket, which is the only one a single-socket server has
    return OvpnMPPeerAdd(device, peer, 0, peer->PeerId, peer->PeerId);
}

_Use_decl_annotations_
NTSTATUS
OvpnMPPeerNewV3(POVPN_DEVICE device, WDFREQUEST request)
{
    POVPN_MP_NEW_PEER_V3 peer;
    NTSTATUS status = WdfRequestRetrieveInputBuffer(request, sizeof(OVPN_MP_NEW_PEER_V3), (PVOID*)&peer, nullptr);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    if ((peer->SocketId < 0) || (peer->SocketId >= OVPN_MP_MAX_SOCKETS)) {
        LOG_ERROR("Socket id out of range", TraceLoggingValue(peer->SocketId, "id"));
        return STATUS_INVALID_PARAMETER;
    }

    // what fits in the 24 bits a data packet has for it
    if ((peer->RxId < 0) || (peer->RxId > OVPN_PEER_ID_MASK) || (peer->TxId < 0) || (peer->TxId > OVPN_PEER_ID_MASK)) {
        LOG_ERROR("Peer id out of range", TraceLoggingValue(peer->RxId, "rx-id"), TraceLoggingValue(peer->TxId, "tx-id"));
        return STATUS_INVALID_PARAMETER;
    }

    return OvpnMPPeerAdd(device, &peer->V1, (ULONG)peer->SocketId, peer->RxId, peer->TxId);
}

VOID OvpnPeerSetDoWork(OvpnPeerContext *peer, LONG keepaliveInterval, LONG keepaliveTimeout, LONG mss)
{
    KIRQL irql;
    irql = ExAcquireSpinLockExclusive(&peer->TxLock);

    if (mss != -1) {
        peer->MSS = (UINT16)mss;
    }

    if (keepaliveInterval != -1) {
        peer->KeepaliveInterval = keepaliveInterval;

        // keepalive xmit timer, sends ping packets
        OvpnTimerSetXmitInterval(peer->Timer, peer->KeepaliveInterval);
    }

    if (keepaliveTimeout != -1) {
        peer->KeepaliveTimeout = keepaliveTimeout;

        // keepalive recv timer, detects keepalive timeout
        OvpnTimerSetRecvTimeout(peer->Timer, peer->KeepaliveTimeout);
    }

    ExReleaseSpinLockExclusive(&peer->TxLock, irql);
}

_Use_decl_annotations_
NTSTATUS OvpnPeerSet(POVPN_DEVICE device, WDFREQUEST request)
{
    LOG_ENTER();

    NTSTATUS status = STATUS_SUCCESS;

    OvpnPeerContext* peer = OvpnGetFirstPeer(device);
    if (peer == nullptr) {
        LOG_ERROR("Peer not added");
        status = STATUS_INVALID_DEVICE_REQUEST;
        goto done;
    }

    POVPN_SET_PEER set_peer = NULL;
    GOTO_IF_NOT_NT_SUCCESS(done, status, WdfRequestRetrieveInputBuffer(request, sizeof(OVPN_SET_PEER), (PVOID*)&set_peer, nullptr));

    LOG_INFO("Set peer", TraceLoggingValue(set_peer->KeepaliveInterval, "interval"),
        TraceLoggingValue(set_peer->KeepaliveTimeout, "timeout"),
        TraceLoggingValue(set_peer->MSS, "MSS"));

    OvpnPeerSetDoWork(peer, set_peer->KeepaliveInterval, set_peer->KeepaliveTimeout, set_peer->MSS);

done:
    if (peer != nullptr) {
        OvpnPeerCtxRelease(peer);
    }

    LOG_EXIT();
    return status;
}

_Use_decl_annotations_
NTSTATUS OvpnMPPeerSet(POVPN_DEVICE device, WDFREQUEST request)
{
    LOG_ENTER();

    NTSTATUS status = STATUS_SUCCESS;

    OvpnPeerContext* peer = nullptr;

    POVPN_MP_SET_PEER set_peer = NULL;
    GOTO_IF_NOT_NT_SUCCESS(done, status, WdfRequestRetrieveInputBuffer(request, sizeof(OVPN_MP_SET_PEER), (PVOID*)&set_peer, nullptr));

    LOG_INFO("MP Set peer", TraceLoggingValue(set_peer->PeerId, "peer-id"),
        TraceLoggingValue(set_peer->KeepaliveInterval, "interval"),
        TraceLoggingValue(set_peer->KeepaliveTimeout, "timeout"),
        TraceLoggingValue(set_peer->MSS, "MSS"));

    peer = OvpnFindPeer(device, set_peer->PeerId, FALSE);
    if (peer == nullptr) {
        LOG_ERROR("Peer not found", TraceLoggingValue(set_peer->PeerId, "peer-id"));
        status = STATUS_INVALID_DEVICE_REQUEST;
        goto done;
    }

    OvpnPeerSetDoWork(peer, set_peer->KeepaliveInterval, set_peer->KeepaliveTimeout, set_peer->MSS);

done:
    if (peer != nullptr) {
        OvpnPeerCtxRelease(peer);
    }

    LOG_EXIT();
    return status;
}

_Use_decl_annotations_
NTSTATUS
OvpnPeerGetStats(POVPN_DEVICE device, WDFREQUEST request, ULONG_PTR* bytesReturned)
{
    NTSTATUS status = STATUS_SUCCESS;

    POVPN_STATS stats = NULL;
    GOTO_IF_NOT_NT_SUCCESS(done, status, WdfRequestRetrieveOutputBuffer(request, sizeof(OVPN_STATS), (PVOID*)&stats, NULL));

    stats->LostInControlPackets = InterlockedCompareExchangeNoFence(&device->Stats.LostInControlPackets, 0, 0);
    stats->LostInDataPackets = InterlockedCompareExchangeNoFence(&device->Stats.LostInDataPackets, 0, 0);
    stats->LostOutControlPackets = InterlockedCompareExchangeNoFence(&device->Stats.LostOutControlPackets, 0, 0);
    stats->LostOutDataPackets = InterlockedCompareExchangeNoFence(&device->Stats.LostOutDataPackets, 0, 0);
    stats->ReceivedControlPackets = InterlockedCompareExchangeNoFence(&device->Stats.ReceivedControlPackets, 0, 0);
    stats->ReceivedDataPackets = InterlockedCompareExchangeNoFence(&device->Stats.ReceivedDataPackets, 0, 0);
    stats->SentControlPackets = InterlockedCompareExchangeNoFence(&device->Stats.SentControlPackets, 0, 0);
    stats->SentDataPackets = InterlockedCompareExchangeNoFence(&device->Stats.SentDataPackets, 0, 0);
    stats->TransportBytesReceived = InterlockedCompareExchangeNoFence64(&device->Stats.TransportBytesReceived, 0, 0);
    stats->TransportBytesSent = InterlockedCompareExchangeNoFence64(&device->Stats.TransportBytesSent, 0, 0);
    stats->TunBytesReceived = InterlockedCompareExchangeNoFence64(&device->Stats.TunBytesReceived, 0, 0);
    stats->TunBytesSent = InterlockedCompareExchangeNoFence64(&device->Stats.TunBytesSent, 0, 0);

    *bytesReturned = sizeof(OVPN_STATS);

done:
    return status;
}

_Use_decl_annotations_
NTSTATUS
OvpnPeerGetStatsV2(POVPN_DEVICE device, WDFREQUEST request, ULONG_PTR* bytesReturned)
{
    *bytesReturned = 0;

    NTSTATUS status = STATUS_SUCCESS;

    POVPN_GET_PEER_STATS getPeerStats = NULL;
    GOTO_IF_NOT_NT_SUCCESS(done, status, WdfRequestRetrieveInputBuffer(request, sizeof(OVPN_GET_PEER_STATS), (PVOID*)&getPeerStats, nullptr));

    POVPN_PEER_STATS outBuf = NULL;

    // requested stats for all peers?
    if (getPeerStats->PeerId == -1) {
        // Ensure the output buffer is at least large enough to hold the required size
        size_t bufferSize;
        LOG_IF_NOT_NT_SUCCESS(status = WdfRequestRetrieveOutputBuffer(request, sizeof(ULONG), (PVOID*)&outBuf, &bufferSize));
        if (!NT_SUCCESS(status)) {
            goto done;
        }

        auto irql = ExAcquireSpinLockExclusive(&device->SpinLock);
        ULONG peerNum = RtlNumberGenericTableElements(&device->Peers);

        // no peers?
        if (peerNum == 0) {
            ExReleaseSpinLockExclusive(&device->SpinLock, irql);
            goto done;
        }

        size_t requiredSize = peerNum * sizeof(OVPN_PEER_STATS);

        // if buffer is too small for the whole data, return the required size
        if (bufferSize < requiredSize) {
            *(ULONG*)outBuf = (ULONG)requiredSize;

            // this is the only working way to return required buffer size to the userspace
            // https://community.osr.com/t/returning-data-when-completing-with-wdfrequestcompletewithinformation-fails/58284/3
            status = STATUS_BUFFER_OVERFLOW;
            *bytesReturned = sizeof(ULONG);
            ExReleaseSpinLockExclusive(&device->SpinLock, irql);
            goto done;
        }

        PVOID restartKey = NULL;
        PVOID ptr;
        int i = 0;
        while ((ptr = RtlEnumerateGenericTableWithoutSplaying(&device->Peers, &restartKey)) != NULL) {
            OvpnPeerContext* peer = *(OvpnPeerContext**)ptr;
            OvpnFillPeerStats(&outBuf[i], peer->PeerId, peer->LinkRxBytes,
                peer->LinkTxBytes, peer->VpnRxBytes, peer->VpnTxBytes);
            ++i;
        }

        ExReleaseSpinLockExclusive(&device->SpinLock, irql);

        *bytesReturned = requiredSize;
    }
    else {
        // return stats for the single peer

        LOG_IF_NOT_NT_SUCCESS(status = WdfRequestRetrieveOutputBuffer(request, sizeof(OVPN_PEER_STATS), (PVOID*)&outBuf, nullptr));
        if (!NT_SUCCESS(status)) {
            goto done;
        }

        OvpnPeerContext *peer = OvpnFindPeer(device, getPeerStats->PeerId, FALSE);
        if (peer == nullptr) {
            status = STATUS_OBJECTID_NOT_FOUND;
            goto done;
        }

        OvpnFillPeerStats(outBuf, peer->PeerId, peer->LinkRxBytes,
            peer->LinkTxBytes, peer->VpnRxBytes, peer->VpnTxBytes);

        OvpnPeerCtxRelease(peer);

        *bytesReturned = sizeof(OVPN_PEER_STATS);
    }

done:
    return status;
}

_Use_decl_annotations_
NTSTATUS
OvpnPeerStartVPN(POVPN_DEVICE device)
{
    LOG_ENTER();

    NTSTATUS status = STATUS_SUCCESS;

    auto peer = OvpnGetFirstPeer(device);
    if (peer == nullptr) {
        LOG_ERROR("Peer not added");
        status = STATUS_INVALID_DEVICE_REQUEST;
        goto done;
    }

    OvpnAdapterSetLinkState(OvpnGetAdapterContext(device->Adapter), MediaConnectStateConnected);

done:
    if (peer != nullptr) {
        OvpnPeerCtxRelease(peer);
    }

    LOG_EXIT();

    return status;
}

static NTSTATUS
OvpnPeerGetAlgHandle(POVPN_DEVICE device, OVPN_CIPHER_ALG cipherAlg, BCRYPT_ALG_HANDLE& algHandle)
{
    NTSTATUS status = STATUS_SUCCESS;

    switch (cipherAlg) {
    case OVPN_CIPHER_ALG_AES_GCM:
        algHandle = device->AesAlgHandle;
        break;

    case OVPN_CIPHER_ALG_CHACHA20_POLY1305:
        algHandle = device->ChachaAlgHandle;
        if (algHandle == NULL) {
            LOG_ERROR("CHACHA20-POLY1305 is not available");
            status = STATUS_INVALID_DEVICE_REQUEST;
        }
        break;

    default:
        break;
    }

    return status;
}

_Use_decl_annotations_
NTSTATUS
OvpnPeerNewKey(POVPN_DEVICE device, WDFREQUEST request)
{
    LOG_ENTER();

    NTSTATUS status = STATUS_SUCCESS;

    POVPN_CRYPTO_DATA cryptoData = NULL;
    OVPN_CRYPTO_DATA_V2 cryptoDataV2{};
    OvpnPeerContext* peer = nullptr;

    GOTO_IF_NOT_NT_SUCCESS(done, status, WdfRequestRetrieveInputBuffer(request, sizeof(OVPN_CRYPTO_DATA), (PVOID*)&cryptoData, nullptr));

    BCRYPT_ALG_HANDLE algHandle = NULL;
    GOTO_IF_NOT_NT_SUCCESS(done, status, OvpnPeerGetAlgHandle(device, cryptoData->CipherAlg, algHandle));

    peer = OvpnFindPeer(device, cryptoData->PeerId, FALSE);
    if (peer == nullptr) {
        LOG_ERROR("Peer not found", TraceLoggingValue(cryptoData->PeerId, "peer-id"));
        status = STATUS_OBJECTID_NOT_FOUND;
        goto done;
    }

    RtlCopyMemory(&cryptoDataV2.V1, cryptoData, sizeof(OVPN_CRYPTO_DATA));

    LOG_IF_NOT_NT_SUCCESS(status = OvpnCryptoNewKey(peer, &cryptoDataV2, algHandle, NULL));

done:
    if (peer != nullptr) {
        OvpnPeerCtxRelease(peer);
    }

    LOG_EXIT();

    return status;
}

_Use_decl_annotations_
NTSTATUS
OvpnPeerNewKeyV2(POVPN_DEVICE device, WDFREQUEST request)
{
    LOG_ENTER();

    NTSTATUS status = STATUS_SUCCESS;
    OvpnPeerContext* peer = nullptr;

    POVPN_CRYPTO_DATA_V2 cryptoDataV2 = NULL;
    GOTO_IF_NOT_NT_SUCCESS(done, status, WdfRequestRetrieveInputBuffer(request, sizeof(OVPN_CRYPTO_DATA_V2), (PVOID*)&cryptoDataV2, nullptr));

    BCRYPT_ALG_HANDLE algHandle = NULL;
    GOTO_IF_NOT_NT_SUCCESS(done, status, OvpnPeerGetAlgHandle(device, cryptoDataV2->V1.CipherAlg, algHandle));

    peer = OvpnFindPeer(device, cryptoDataV2->V1.PeerId, FALSE);

    if (peer == nullptr) {
        LOG_ERROR("Peer not found", TraceLoggingValue(cryptoDataV2->V1.PeerId, "peer-id"));
        status = STATUS_OBJECTID_NOT_FOUND;
        goto done;
    }

    LOG_IF_NOT_NT_SUCCESS(status = OvpnCryptoNewKey(peer, cryptoDataV2, algHandle, device->HkdfAlgHandle));

done:
    if (peer != nullptr) {
        OvpnPeerCtxRelease(peer);
    }

    LOG_EXIT();

    return status;
}

NTSTATUS
OvpnPeerDoSwapKeys(POVPN_DEVICE device, INT32 peerId)
{
    LOG_INFO("Swap Keys", TraceLoggingValue(peerId, "peer-id"));

    // in client mode this returns the only peer
    OvpnPeerContext* peer = OvpnFindPeer(device, peerId, FALSE);
    if (peer != nullptr) {
        OvpnCryptoSwapKeys(peer);

        OvpnPeerCtxRelease(peer);

        return STATUS_SUCCESS;
    }
    else {
        LOG_ERROR("Peer not found", TraceLoggingValue(peerId, "peer-id"));
        return STATUS_INVALID_DEVICE_REQUEST;
    }
}

_Use_decl_annotations_
NTSTATUS
OvpnPeerSwapKeys(POVPN_DEVICE device)
{
    // in client mode peer-id doesn't matter
    return OvpnPeerDoSwapKeys(device, 0);
}

PCCH
OvpnPeerGetDelReasonString(OVPN_DEL_PEER_REASON reason) {
    switch (reason) {
    case OVPN_DEL_PEER_REASON_TEARDOWN:
        return "Teardown";
    case OVPN_DEL_PEER_REASON_USERSPACE:
        return "Userspace";
    case OVPN_DEL_PEER_REASON_EXPIRED:
        return "Expired";
    case OVPN_DEL_PEER_REASON_TRANSPORT_ERROR:
        return "Transport Error";
    case OVPN_DEL_PEER_REASON_TRANSPORT_DISCONNECT:
        return "Transport Disconnect";
    default:
        return "Unknown Reason";
    }
}

_Use_decl_annotations_
NTSTATUS
OvpnPeerDelete(POVPN_DEVICE device, INT32 peerId, OVPN_DEL_PEER_REASON reason, BOOLEAN notify)
{
    NTSTATUS status = STATUS_SUCCESS;

    LOG_INFO("Deleting peer", TraceLoggingValue(peerId, "peer-id"), TraceLoggingValue(OvpnPeerGetDelReasonString(reason), "reason"));

    // get peer from main table
    OvpnPeerContext* peer = OvpnFindPeer(device, peerId, FALSE);
    if (peer != nullptr) {
        OvpnDeletePeerFromTable(device, &device->PeersByRxId, peer, "rx-id");
        OvpnDeletePeerFromTable(device, &device->PeersByTransport, peer, "transport");
        OvpnDeletePeerFromTable(device, &device->PeersByVpn4, peer, "vpn4");
        OvpnDeletePeerFromTable(device, &device->PeersByVpn6, peer, "vpn6");
        OvpnDeletePeerFromTable(device, &device->Peers, peer, "peers");

        device->IRoutesIPV4.RemoveByPeerId(peer->PeerId);
        device->IRoutesIPV6.RemoveByPeerId(peer->PeerId);

        OvpnPeerCtxRelease(peer);

        // notify userspace
        if (notify) {
            OvpnDeviceNotifyPeerDel(device, peerId, reason);
        }
    } else {
        status = STATUS_NOT_FOUND;
        LOG_WARN("Peer not found", TraceLoggingValue(peerId, "peer-id"));
    }

    return status;
}

_Use_decl_annotations_
NTSTATUS
OvpnMPPeerDelete(POVPN_DEVICE device, WDFREQUEST request)
{
    NTSTATUS status = STATUS_SUCCESS;

    LOG_ENTER();

    POVPN_MP_DEL_PEER del_peer = NULL;
    GOTO_IF_NOT_NT_SUCCESS(done, status, WdfRequestRetrieveInputBuffer(request, sizeof(OVPN_MP_DEL_PEER), (PVOID*)&del_peer, nullptr));

    LOG_IF_NOT_NT_SUCCESS(status = OvpnPeerDelete(device, del_peer->PeerId, OVPN_DEL_PEER_REASON_USERSPACE, TRUE));

done:
    LOG_EXIT();

    return status;
}

_Use_decl_annotations_
NTSTATUS
OvpnMPPeerSwapKeys(POVPN_DEVICE device, WDFREQUEST request)
{
    NTSTATUS status = STATUS_SUCCESS;

    POVPN_MP_SWAP_KEYS swap_keys = NULL;
    GOTO_IF_NOT_NT_SUCCESS(done, status, WdfRequestRetrieveInputBuffer(request, sizeof(OVPN_MP_SWAP_KEYS), (PVOID*)&swap_keys, nullptr));

    LOG_IF_NOT_NT_SUCCESS(status = OvpnPeerDoSwapKeys(device, swap_keys->PeerId));

done:
    return status;
}

_Use_decl_annotations_
VOID
OvpnPeerSetLocal(OvpnPeerContext* peer, const OVPN_LOCAL_ADDR* local)
{
    // read without the lock: it rarely changes, and a torn read only costs a write
    if (RtlEqualMemory(&peer->Local, local, sizeof(*local))) {
        return;
    }

    ExAcquireSpinLockExclusiveAtDpcLevel(&peer->TxLock);
    peer->Local = *local;
    ExReleaseSpinLockExclusiveFromDpcLevel(&peer->TxLock);

    if (local->Family == AF_INET)
        LOG_INFO("Peer local address", TraceLoggingValue(peer->PeerId, "peer-id"),
            TraceLoggingIPv4Address(local->IPv4.S_un.S_addr, "local"), TraceLoggingValue(local->IfIndex, "if"));
    else
        LOG_INFO("Peer local address", TraceLoggingValue(peer->PeerId, "peer-id"),
            TraceLoggingIPv6Address(&local->IPv6, "local"), TraceLoggingValue(local->IfIndex, "if"));
}

_Use_decl_annotations_
VOID
OvpnPeerResetLocal(POVPN_DEVICE device, INT32 peerId, const OVPN_LOCAL_ADDR* failed)
{
    OvpnPeerContext* peer = OvpnFindPeer(device, peerId, KeGetCurrentIrql() == DISPATCH_LEVEL);
    if (peer == NULL) {
        return;
    }

    // only the address that failed: it may have moved on since
    KIRQL irql = ExAcquireSpinLockExclusive(&peer->TxLock);
    BOOLEAN reset = RtlEqualMemory(&peer->Local, failed, sizeof(*failed));
    if (reset) {
        RtlZeroMemory(&peer->Local, sizeof(peer->Local));
    }
    ExReleaseSpinLockExclusive(&peer->TxLock, irql);

    if (reset) {
        LOG_WARN("Cannot send from the peer's local address, letting the OS pick", TraceLoggingValue(peerId, "peer-id"));
    }

    OvpnPeerCtxRelease(peer);
}

NTSTATUS
OvpnPeerHandleFloat(OVPN_DEVICE* device, OvpnPeerContext *peer, PSOCKADDR sa, BOOLEAN dpc)
{
    OvpnPeerContext* lookup_peer = OvpnFindPeerTransport(device, peer->Socket, sa, dpc);

    // no float?
    if (lookup_peer == peer) {
        OvpnPeerCtxRelease(lookup_peer);
        return STATUS_SUCCESS;
    }

    // deny float to a taken address
    if (lookup_peer != nullptr) {
        if (sa->sa_family == AF_INET)
            LOG_INFO("Deny float to a taken address", TraceLoggingValue(peer->PeerId, "peer-id-src"),
                TraceLoggingValue(lookup_peer->PeerId, "peer-id-dst"),
                TraceLoggingIPv4Address(peer->TransportAddrs.Remote.IPv4.sin_addr.S_un.S_addr, "src"),
                TraceLoggingIPv4Address(((SOCKADDR_IN*)sa)->sin_addr.S_un.S_addr, "dst"));
        else
            LOG_INFO("Deny float to a taken address", TraceLoggingValue(peer->PeerId, "peer-id-src"),
                TraceLoggingValue(lookup_peer->PeerId, "peer-id-dst"),
                TraceLoggingIPv6Address(&peer->TransportAddrs.Remote.IPv6.sin6_addr, "src"),
                TraceLoggingIPv6Address(&((SOCKADDR_IN6*)sa)->sin6_addr, "dst"));

        OvpnPeerCtxRelease(lookup_peer);

        return STATUS_ADDRESS_ALREADY_EXISTS;
    }

    // commit float

    if (sa->sa_family == AF_INET)
        LOG_INFO("Peer floated", TraceLoggingValue(peer->PeerId, "peer-id"),
            TraceLoggingIPv4Address(peer->TransportAddrs.Remote.IPv4.sin_addr.S_un.S_addr, "src"),
            TraceLoggingIPv4Address(((SOCKADDR_IN*)sa)->sin_addr.S_un.S_addr, "dst"));
    else
        LOG_INFO("Peer floated", TraceLoggingValue(peer->PeerId, "peer-id"),
            TraceLoggingIPv6Address(&peer->TransportAddrs.Remote.IPv6.sin6_addr, "src"),
            TraceLoggingIPv6Address(&((SOCKADDR_IN6*)sa)->sin6_addr, "dst"));

    // remove peer from by-transport-address hashtable
    OvpnDeletePeerFromTable(device, &device->PeersByTransport, peer, "transport");

    // modify peer's transport address
    {
        KIRQL kirql;
        kirql = ExAcquireSpinLockExclusive(&peer->TxLock);

        // update peer's transport address
        if (sa->sa_family == AF_INET)
            RtlCopyMemory(&peer->TransportAddrs.Remote.IPv4, sa, sizeof(SOCKADDR_IN));
        else
            RtlCopyMemory(&peer->TransportAddrs.Remote.IPv6, sa, sizeof(SOCKADDR_IN6));

        ExReleaseSpinLockExclusive(&peer->TxLock, kirql);
    }

    // add peer back to by-transport-address hashtable
    LOG_IF_NOT_NT_SUCCESS(OvpnAddPeerToTable(device, &device->PeersByTransport, peer));

    LOG_IF_NOT_NT_SUCCESS(OvpnDeviceNotifyPeerFloat(device, peer->PeerId, sa));

    return STATUS_SUCCESS;
}
