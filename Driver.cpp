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

#include <intrin.h>
#include <ntddk.h>
#include <wsk.h>
#include <wdf.h>
#include <wdfrequest.h>

#include "bufferpool.h"
#include "control.h"
#include "driver.h"
#include "trace.h"
#include "peer.h"
#include "pktmode.h"
#include "uapi\ovpn-dco.h"
#include "socket.h"

TRACELOGGING_DEFINE_PROVIDER(g_hOvpnEtwProvider,
  "OpenVPN.OvpnDCO",
  (0x4970f9cf, 0x2c0c, 0x4f11, 0xb1, 0xcc, 0xe3, 0xa1, 0xe9, 0x95, 0x88, 0x33));

// WSK Client Dispatch table that denotes the WSK version
// that the WSK application wants to use and optionally a pointer
// to the WskClientEvent callback function
const WSK_CLIENT_DISPATCH WskAppDispatch = { MAKE_WSK_VERSION(1,0), 0, NULL };

EVT_WDF_DRIVER_UNLOAD OvpnEvtDriverUnload;

_Use_decl_annotations_
VOID
OvpnEvtDriverUnload(_In_ WDFDRIVER driver)
{
    UNREFERENCED_PARAMETER(driver);

    LOG_ENTER();
    LOG_EXIT();

    TraceLoggingUnregister(g_hOvpnEtwProvider);

    // tail call optimization incorrectly eliminates TraceLoggingUnregister() call
    // add __nop() to prevent TCO
    __nop();
}

EVT_WDF_OBJECT_CONTEXT_CLEANUP OvpnEvtDriverCleanup;

_Use_decl_annotations_
VOID OvpnEvtDriverCleanup(_In_ WDFOBJECT driver)
{
    UNREFERENCED_PARAMETER(driver);

    LOG_ENTER();
    LOG_EXIT();
}

EXTERN_C DRIVER_INITIALIZE DriverEntry;

#ifdef ALLOC_PRAGMA
#pragma alloc_text (INIT, DriverEntry)
#endif

_Use_decl_annotations_
NTSTATUS
DriverEntry(_In_ PDRIVER_OBJECT driverObject, _In_ PUNICODE_STRING registryPath)
{
    WSK_CLIENT_NPI wskClientNpi = {};

    NTSTATUS status;
    BOOLEAN traceLoggingRegistered = FALSE;
    GOTO_IF_NOT_NT_SUCCESS(done, status, TraceLoggingRegister(g_hOvpnEtwProvider));
    traceLoggingRegistered = TRUE;

    LOG_INFO("Driver Version", TraceLoggingValue(OVPN_DCO_VERSION_MAJOR, "Major"),
        TraceLoggingValue(OVPN_DCO_VERSION_MINOR, "Minor"),
        TraceLoggingValue(OVPN_DCO_VERSION_PATCH, "Patch"));

    WDF_OBJECT_ATTRIBUTES driverAttrs;
    WDF_OBJECT_ATTRIBUTES_INIT(&driverAttrs);
    WDF_OBJECT_ATTRIBUTES_SET_CONTEXT_TYPE(&driverAttrs, OVPN_DRIVER);
    driverAttrs.EvtCleanupCallback = OvpnEvtDriverCleanup;

    WDF_DRIVER_CONFIG driverConfig;
    WDF_DRIVER_CONFIG_INIT(&driverConfig, OvpnEvtDeviceAdd);
    driverConfig.EvtDriverUnload = OvpnEvtDriverUnload;
    GOTO_IF_NOT_NT_SUCCESS(done, status, WdfDriverCreate(driverObject, registryPath, &driverAttrs, &driverConfig, WDF_NO_HANDLE));

#if DBG
    // Test hook, checked builds only: REG_DWORD "TestAeadUsageLimit" under
    // HKLM\SYSTEM\CurrentControlSet\Services\ovpn-dco\Parameters caps the
    // AEAD usage limit so epoch keys rotate every few packets instead of every
    // few hundred gigabytes. Used to stress epoch rotation under traffic.
    {
        WDFKEY paramsKey;
        if (NT_SUCCESS(WdfDriverOpenParametersRegistryKey(WdfGetDriver(), KEY_READ, WDF_NO_OBJECT_ATTRIBUTES, &paramsKey))) {
            DECLARE_CONST_UNICODE_STRING(valueName, L"TestAeadUsageLimit");
            ULONG value = 0;
            if (NT_SUCCESS(WdfRegistryQueryULong(paramsKey, &valueName, &value)) && (value != 0)) {
                g_OvpnTestAeadUsageLimit = value;
                LOG_WARN("TEST HOOK: AEAD usage limit capped", TraceLoggingValue(value, "limit"));
            }
            WdfRegistryClose(paramsKey);
        }
    }
#endif

    // Register the WSK application
    wskClientNpi.ClientContext = NULL;
    wskClientNpi.Dispatch = &WskAppDispatch;

    POVPN_DRIVER driverCtx = OvpnGetDriverContext(WdfGetDriver());
    GOTO_IF_NOT_NT_SUCCESS(done, status, WskRegister(&wskClientNpi, &driverCtx->WskRegistration));

done:
    if (traceLoggingRegistered) {
        if (!NT_SUCCESS(status)) {
            TraceLoggingUnregister(g_hOvpnEtwProvider);
        }
    }

    LOG_EXIT();

    return status;
}

_Use_decl_annotations_
VOID
OvpnCompleteReadFromRxBuffer(POVPN_DEVICE device, WDFREQUEST request, OVPN_RX_BUFFER* buffer)
{
    NTSTATUS status;

    // retrieve IO request buffer
    PVOID inputBuffer;
    size_t inputBufferLength;

    ULONG_PTR bytesSent = buffer->Len;

    LOG_IF_NOT_NT_SUCCESS(status = WdfRequestRetrieveOutputBuffer(request, buffer->Len, &inputBuffer, &inputBufferLength));
    if (NT_SUCCESS(status)) {
        // copy packet into IO request buffer
        RtlCopyMemory(inputBuffer, buffer->Data, buffer->Len);
        InterlockedIncrementNoFence(&device->Stats.ReceivedControlPackets);
    }
    else {
        if (status == STATUS_BUFFER_TOO_SMALL) {
            LOG_ERROR("Buffer too small, packet size <pktsize>, buffer size <bufsize>",
                TraceLoggingValue(buffer->Len, "pktsize"), TraceLoggingValue(inputBufferLength, "bufsize"));
        }

        // packet is dropped; the inline path in socket.cpp counts the same failure
        InterlockedIncrementNoFence(&device->Stats.LostInControlPackets);

        bytesSent = 0;
    }

    // return the buffer first: completing can let device remove delete the pool
    OvpnRxBufferPoolPut(buffer);

    // complete IO request
    WdfRequestCompleteWithInformation(request, status, bytesSent);
}

EVT_WDF_IO_QUEUE_IO_READ OvpnEvtIoRead;

_Use_decl_annotations_
VOID
OvpnEvtIoRead(WDFQUEUE queue, WDFREQUEST request, size_t length)
{
    UNREFERENCED_PARAMETER(length);

    POVPN_DEVICE device = OvpnGetDeviceContext(WdfIoQueueGetDevice(queue));

    // packet mode has no control channel: reads and writes carry the adapter's packets
    if (device->Mode == OVPN_MODE_PKT) {
        NTSTATUS status = OvpnPktRead(device, request);
        if (status != STATUS_PENDING) {
            WdfRequestCompleteWithInformation(request, status, 0);
        }
        return;
    }

    // do we have pending control packets? no lock needed, we don't park the request
    LIST_ENTRY* entry = OvpnBufferQueueDequeue(device->ControlRxBufferQueue);
    if (entry == NULL) {
        // park first so the receive path can see us, then re-check under the lock,
        // which must not span the forward - that can dispatch a read to us
        NTSTATUS forwardStatus = WdfRequestForwardToIoQueue(request, device->PendingReadsQueue);
        if (!NT_SUCCESS(forwardStatus)) {
            // belongs to no queue now; leaving it stalls the sequential default queue
            LOG_ERROR("WdfRequestForwardToIoQueue failed", TraceLoggingNTStatus(forwardStatus, "status"));
            WdfRequestCompleteWithInformation(request, forwardStatus, 0);
            return;
        }

        KIRQL irql = ExAcquireSpinLockExclusive(&device->ControlRxLock);
        entry = OvpnBufferQueueDequeue(device->ControlRxBufferQueue);
        if (entry != NULL) {
            // a packet arrived while we parked; serve it with any parked request
            if (!NT_SUCCESS(WdfIoQueueRetrieveNextRequest(device->PendingReadsQueue, &request))) {
                // put it back under the same lock, so it never looks transiently empty
                OvpnBufferQueueEnqueueHead(device->ControlRxBufferQueue, entry);
                entry = NULL;
            }
        }
        ExReleaseSpinLockExclusive(&device->ControlRxLock, irql);

        if (entry == NULL) {
            // request is parked, the receive path will serve it
            return;
        }

        LOG_INFO("Served a control packet that raced request parking");
    }

    OvpnCompleteReadFromRxBuffer(device, request, CONTAINING_RECORD(entry, OVPN_RX_BUFFER, QueueListEntry));
}

EVT_WDF_IO_QUEUE_IO_WRITE OvpnEvtIoWrite;

_Use_decl_annotations_
VOID
OvpnEvtIoWrite(WDFQUEUE queue, WDFREQUEST request, size_t length)
{
    NTSTATUS status = STATUS_SUCCESS;

    POVPN_DEVICE device = OvpnGetDeviceContext(WdfIoQueueGetDevice(queue));

    if (device->Mode == OVPN_MODE_PKT) {
        status = OvpnPktWrite(device, request);
        WdfRequestCompleteWithInformation(request, status, NT_SUCCESS(status) ? length : 0);
        return;
    }

    OVPN_TX_BUFFER* txBuf = NULL;

    // a multi-socket server names the socket in the header, else it is slot 0
    BOOLEAN const multiSocket = OvpnSocketIsMultiSocket(device);
    OvpnSocket* socket = NULL;
    if (!multiSocket) {
        socket = OvpnSocketGet(device);
        if (socket == NULL) {
            status = STATUS_INVALID_DEVICE_STATE;
            LOG_ERROR("TransportSocket is not initialized");
            WdfRequestCompleteWithInformation(request, status, 0);
            return;
        }
    }

    // get request buffer
    PVOID buf;
    size_t bufLen;
    // in MP mode the buffer is prepended with SOCKADDR; require at least
    // sa_family to be present so the sa_family read below is in-bounds.
    GOTO_IF_NOT_NT_SUCCESS(error, status, WdfRequestRetrieveInputBuffer(request,
        device->Mode == OVPN_MODE_MP ? sizeof(USHORT) : 0, &buf, &bufLen));

    PSOCKADDR sa = NULL;

    // contains peer's remote address
    SOCKADDR_STORAGE sa_st;

    // an IPv4 remote as a dual-stack socket takes it
    SOCKADDR_IN6 mapped;

    // the address to send from, for a multi-socket server's caller that names one
    OVPN_LOCAL_ADDR local;
    RtlZeroMemory(&local, sizeof(local));

    if (multiSocket) {
        if (bufLen <= sizeof(OVPN_MP_CONTROL_HDR_V3)) {
            status = STATUS_INVALID_MESSAGE;
            LOG_ERROR("Message too short", TraceLoggingValue(bufLen, "msgLen"), TraceLoggingValue(sizeof(OVPN_MP_CONTROL_HDR_V3), "minLen"));
            goto error;
        }

        POVPN_MP_CONTROL_HDR_V3 hdr = (POVPN_MP_CONTROL_HDR_V3)buf;
        if ((hdr->Remote.si_family != AF_INET) && (hdr->Remote.si_family != AF_INET6)) {
            LOG_ERROR("Invalid address family", TraceLoggingValue(hdr->Remote.si_family, "AF"));
            status = STATUS_INVALID_ADDRESS;
            goto error;
        }

        if (hdr->Reserved != 0) {
            LOG_ERROR("Reserved header field is not zero", TraceLoggingValue(hdr->Reserved, "reserved"));
            status = STATUS_INVALID_PARAMETER;
            goto error;
        }

        if ((hdr->Local.si_family != AF_UNSPEC) && (hdr->Local.si_family != AF_INET) && (hdr->Local.si_family != AF_INET6)) {
            LOG_ERROR("Invalid local address family", TraceLoggingValue(hdr->Local.si_family, "AF"));
            status = STATUS_INVALID_ADDRESS;
            goto error;
        }
        OvpnLocalAddrFromSockaddr((const SOCKADDR*)&hdr->Local, &local);

        socket = OvpnSocketGetById(device, hdr->SocketId);
        if (socket == NULL) {
            LOG_ERROR("No such socket", TraceLoggingValue(hdr->SocketId, "id"));
            status = STATUS_INVALID_PARAMETER;
            goto error;
        }

        sa = (PSOCKADDR)&hdr->Remote;
        buf = (char*)buf + sizeof(OVPN_MP_CONTROL_HDR_V3);
        bufLen -= sizeof(OVPN_MP_CONTROL_HDR_V3);
    }
    else if (device->Mode == OVPN_MODE_MP) {
        // buffer is prepended with SOCKADDR

        sa = (PSOCKADDR)buf;
        switch (sa->sa_family) {
        case AF_INET:
            if (bufLen <= sizeof(SOCKADDR_IN)) {
                status = STATUS_INVALID_MESSAGE;
                LOG_ERROR("Message too short", TraceLoggingValue(bufLen, "msgLen"), TraceLoggingValue(sizeof(SOCKADDR_IN), "minLen"));
                goto error;
            }

            buf = (char*)buf + sizeof(SOCKADDR_IN);
            bufLen -= sizeof(SOCKADDR_IN);
            break;

        case AF_INET6:
            if (bufLen <= sizeof(SOCKADDR_IN6)) {
                status = STATUS_INVALID_MESSAGE;
                LOG_ERROR("Message too short", TraceLoggingValue(bufLen, "msgLen"), TraceLoggingValue(sizeof(SOCKADDR_IN6), "minLen"));
                goto error;
            }

            buf = (char*)buf + sizeof(SOCKADDR_IN6);
            bufLen -= sizeof(SOCKADDR_IN6);
            break;

        default:
            LOG_ERROR("Invalid address family", TraceLoggingValue(sa->sa_family, "AF"));
            status = STATUS_INVALID_ADDRESS;
            goto error;
        }
    }
    else {
        OvpnPeerContext* peer = OvpnGetFirstPeer(device);
        if (peer != nullptr) {
            OvpnSocketCopyRemoteToSockaddr(peer->TransportAddrs.Remote, &sa_st);
            OvpnPeerCtxRelease(peer);

            sa = (PSOCKADDR)&sa_st;
        }
    }

    if (sa != NULL) {
        sa = OvpnSocketSendAddr(socket, sa, &mapped);
    }

    // fetch tx buffer
    GOTO_IF_NOT_NT_SUCCESS(error, status, OvpnTxBufferPoolGet(device->TxBufferPool, &txBuf));

    if (bufLen > OVPN_DCO_MTU_MAX) {
        status = STATUS_INVALID_BUFFER_SIZE;
        LOG_ERROR("Control message exceeds maximum size", TraceLoggingValue(bufLen, "msgLen"), TraceLoggingValue(OVPN_DCO_MTU_MAX, "max"));
        goto error;
    }

    // copy data from request to tx buffer
    PUCHAR data = OvpnBufferPut(txBuf, bufLen);
    RtlCopyMemory(data, buf, bufLen);

    txBuf->ControlChannel = TRUE;

    // TCP is a stream, so keep the request parked: sends stay ordered and the caller
    // still learns how the send went.
    if (socket->Tcp) {
        txBuf->IoQueue = device->PendingWritesQueue;
        GOTO_IF_NOT_NT_SUCCESS(error, status, WdfRequestForwardToIoQueue(request, device->PendingWritesQueue));

        LOG_IF_NOT_NT_SUCCESS(status = OvpnSocketSend(socket, txBuf, sa, &local));
        goto done_not_complete;
    }

    // The payload is copied, so a datagram send completes here, the way a socket does -
    // until too many are in flight. Then the request is parked on its own send the way
    // a TCP write is, which is the only thing that makes a writer wait: without it a
    // caller outruns the completions and the buffers pile up in the transmit pool.
    BOOLEAN const park = InterlockedCompareExchange(&device->TxControlInFlight, 0, 0) >= OVPN_TX_CONTROL_INFLIGHT_MAX;
    if (park) {
        if (InterlockedExchange(&device->TxControlWaiting, 1) == 0) {
            LOG_WARN("Control writes are outrunning their sends, so writers now wait",
                     TraceLoggingValue(OVPN_TX_CONTROL_INFLIGHT_MAX, "limit"));
        }
        txBuf->IoQueue = device->PendingWritesQueue;
        GOTO_IF_NOT_NT_SUCCESS(error, status, WdfRequestForwardToIoQueue(request, device->PendingWritesQueue));
    }

    InterlockedIncrement(&device->TxControlInFlight);

    NTSTATUS sendStatus;
    LOG_IF_NOT_NT_SUCCESS(sendStatus = OvpnSocketSend(socket, txBuf, sa, &local));
    txBuf = NULL; // the send owns it now

    if (park) {
        goto done_not_complete;
    }

    // STATUS_PENDING would leave the caller's overlapped write looking unfinished
    status = NT_SUCCESS(sendStatus) ? STATUS_SUCCESS : sendStatus;

error:
    if (txBuf != NULL) {
        OvpnTxBufferPoolPut(txBuf);
    }

    WdfRequestCompleteWithInformation(request, status, NT_SUCCESS(status) ? length : 0);

done_not_complete:
    OvpnSocketRelease(socket);
}

NTSTATUS
OvpnSetMode(POVPN_DEVICE device, WDFREQUEST request)
{
    POVPN_SET_MODE mode;
    NTSTATUS status = WdfRequestRetrieveInputBuffer(request, sizeof(OVPN_SET_MODE), (PVOID*)&mode, NULL);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    if (device->Mode != OVPN_MODE_P2P) {
        LOG_ERROR("mode already set");
        return STATUS_ALREADY_INITIALIZED;
    }

    status = STATUS_SUCCESS;

    LOG_INFO("Set mode", TraceLoggingValue(static_cast<int>(mode->Mode), "mode"));

    if (mode->Mode == OVPN_MODE_MP) {
        OvpnAdapterSetLinkState(OvpnGetAdapterContext(device->Adapter), MediaConnectStateConnected);

        device->Mode = mode->Mode;
    }
    else if (mode->Mode == OVPN_MODE_PKT) {
        // a P2P socket would keep feeding the adapter behind packet mode's back
        if (OvpnSocketAny(device)) {
            return STATUS_INVALID_DEVICE_STATE;
        }

        OvpnPktStart(device);
        OvpnAdapterSetLinkState(OvpnGetAdapterContext(device->Adapter), MediaConnectStateConnected);

        device->Mode = mode->Mode;
    }
    else if (mode->Mode == OVPN_MODE_P2P) {
        device->Mode = mode->Mode;
    } else {
        status = STATUS_INVALID_PARAMETER;
    }

    return status;
}

static BOOLEAN
OvpnDeviceCheckMode(OVPN_MODE mode, ULONG code)
{
    if (mode == OVPN_MODE_PKT) {
        switch (code) {
        case OVPN_IOCTL_GET_VERSION:
        case OVPN_IOCTL_GET_STATS:
        case OVPN_IOCTL_SET_MODE:
            return TRUE;
        }
        return FALSE;
    }

    if (mode == OVPN_MODE_MP) {
        switch (code) {
        // all those IOCTLs are only for P2P mode
        case OVPN_IOCTL_NEW_PEER:
        case OVPN_IOCTL_DEL_PEER:
        case OVPN_IOCTL_SWAP_KEYS:
        case OVPN_IOCTL_SET_PEER:
        case OVPN_IOCTL_START_VPN:
            return FALSE;
        }
    }
    else if (mode == OVPN_MODE_P2P) {
        switch (code) {
        // those IOCTLs are for MP mode
        case OVPN_IOCTL_MP_START_VPN:
        case OVPN_IOCTL_MP_START_VPN_V3:
        case OVPN_IOCTL_MP_NEW_PEER:
        case OVPN_IOCTL_MP_NEW_PEER_V3:
        case OVPN_IOCTL_MP_STOP_SOCKET_V3:
        case OVPN_IOCTL_MP_SET_PEER:
        case OVPN_IOCTL_MP_DEL_PEER:
        case OVPN_IOCTL_MP_SWAP_KEYS:
        case OVPN_IOCTL_MP_ADD_IROUTE:
        case OVPN_IOCTL_MP_DEL_IROUTE:
            return FALSE;
        }
    }

    return TRUE;
}

static NTSTATUS
OvpnStopVPN(_In_ POVPN_DEVICE device)
{
    LOG_ENTER();

    OvpnCleanupPeerTable(device, &device->PeersByTransport);
    OvpnCleanupPeerTable(device, &device->PeersByVpn6);
    OvpnCleanupPeerTable(device, &device->PeersByVpn4);
    OvpnCleanupPeerTable(device, &device->PeersByRxId);
    OvpnCleanupPeerTable(device, &device->Peers);

    // The peers are gone, so letting go of the slots' references is usually the last
    // one and the sockets close here. Anything still sending keeps one alive until it is
    // done, and closes it then.
    OvpnSocketRetireAll(device);

    KIRQL kirql = ExAcquireSpinLockExclusive(&device->SpinLock);
    BOOLEAN const wasPkt = (device->Mode == OVPN_MODE_PKT);
    device->Mode = OVPN_MODE_P2P;
    ExReleaseSpinLockExclusive(&device->SpinLock, kirql);

    if (wasPkt) {
        OvpnPktStop(device);
    }

    // the next session, client or server, chooses its own home core, if any
    WriteNoFence(&device->NicRxCpuPlus1, 0);
    WriteULong64NoFence((volatile DWORD64*)&device->RxHomeIndexMask, 0);
    WriteULong64NoFence((volatile DWORD64*)&device->RxHomeAffinity, 0);
    device->RxHomeForNicPlus1 = 0;
    device->RxNicSamplePlus1 = 0;
    device->RxNicScore = 0;

    // no receive callbacks after the close; let the packets they handed off land first
    OvpnRxWorkersFlush(&device->RxWorkers);

    // flush buffers in control queue so that client won't get control channel messages from previous session.
    // under ControlRxLock: else a reader's put-back re-fills the queue after the drain
    KIRQL controlRxIrql = ExAcquireSpinLockExclusive(&device->ControlRxLock);

    while (LIST_ENTRY* entry = OvpnBufferQueueDequeue(device->ControlRxBufferQueue)) {
        OVPN_RX_BUFFER* buffer = CONTAINING_RECORD(entry, OVPN_RX_BUFFER, QueueListEntry);
        // return buffer back to pool
        OvpnRxBufferPoolPut(buffer);
    }

    ExReleaseSpinLockExclusive(&device->ControlRxLock, controlRxIrql);

    // outside the lock: completing a request can dispatch another one to us
    WDFREQUEST request;
    while (NT_SUCCESS(WdfIoQueueRetrieveNextRequest(device->PendingReadsQueue, &request))) {
        ULONG_PTR bytesCopied = 0;
        LOG_INFO("Cancel pending read requests");
        WdfRequestCompleteWithInformation(request, STATUS_CANCELLED, bytesCopied);
    }

    while (NT_SUCCESS(WdfIoQueueRetrieveNextRequest(device->PendingNotificationRequestsQueue, &request))) {
        ULONG_PTR bytesCopied = 0;
        LOG_INFO("Cancel pending notifications");
        WdfRequestCompleteWithInformation(request, STATUS_CANCELLED, bytesCopied);
    }

    while (NT_SUCCESS(WdfIoQueueRetrieveNextRequest(device->PendingWritesQueue, &request))) {
        ULONG_PTR bytesCopied = 0;
        LOG_INFO("Cancel pending write requests");
        WdfRequestCompleteWithInformation(request, STATUS_CANCELLED, bytesCopied);
    }

    while (NT_SUCCESS(WdfIoQueueRetrieveNextRequest(device->PendingNewPeerQueue, &request))) {
        ULONG_PTR bytesCopied = 0;
        LOG_INFO("Cancel pending new peer requests");
        WdfRequestCompleteWithInformation(request, STATUS_CANCELLED, bytesCopied);
    }

    device->PendingNotificationsQueue.FlushEvents();

    device->IRoutesIPV4.Cleanup();
    device->IRoutesIPV6.Cleanup();

    LOG_EXIT();

    return STATUS_SUCCESS;
}

_Must_inspect_result_
_IRQL_requires_(PASSIVE_LEVEL)
_IRQL_requires_same_
NTSTATUS
OvpnMPStartVPN(POVPN_DEVICE device, WDFREQUEST request, ULONG_PTR* bytesReturned)
{
    NTSTATUS status = STATUS_SUCCESS;

    LOG_ENTER();

    KIRQL kirql = ExAcquireSpinLockExclusive(&device->SpinLock);
    if (device->MultiSocket) {
        ExReleaseSpinLockExclusive(&device->SpinLock, kirql);

        status = STATUS_INVALID_DEVICE_STATE;

        goto done;
    }
    else if (device->SocketSlots[0] != NULL) {
        ExReleaseSpinLockExclusive(&device->SpinLock, kirql);

        status = STATUS_ALREADY_INITIALIZED;

        goto done;
    }
    else {
        ExReleaseSpinLockExclusive(&device->SpinLock, kirql);

        POVPN_MP_START_VPN addrIn = NULL;
        GOTO_IF_NOT_NT_SUCCESS(done, status, WdfRequestRetrieveInputBuffer(request, sizeof(OVPN_MP_START_VPN), (PVOID*)&addrIn, NULL));

        if ((addrIn->ListenAddress.Addr4.sin_family != AF_INET) &&
            (addrIn->ListenAddress.Addr4.sin_family != AF_INET6))
        {
            status = STATUS_INVALID_DEVICE_REQUEST;
            LOG_ERROR("Unknown address family in ListenAddress",
                TraceLoggingValue(addrIn->ListenAddress.Addr4.sin_family, "AF"));
            goto done;
        }

        OvpnSocket* socket = NULL;

        // Bind to the address provided
        status = OvpnSocketCreate(device, 0, addrIn->ListenAddress.Addr4.sin_family, FALSE,
            (PSOCKADDR)&addrIn->ListenAddress, NULL, 0,
            addrIn->IPv6Only > 0 ? TRUE : FALSE, &socket);
        if (!NT_SUCCESS(status)) {
            LOG_ERROR("Socket create failed", TraceLoggingValue((UINT32)status),
                TraceLoggingHexUInt32(*(UINT32*)(&addrIn->ListenAddress.Addr4.sin_addr), "addr"));
            goto done;
        }

        OvpnSocketPublish(device, socket);

        // the slot holds it now
        OvpnSocketRelease(socket);

        // we might bind the socket to port 0 and we want to get actual port back to userspace
        POVPN_MP_START_VPN addrOut = NULL;
        GOTO_IF_NOT_NT_SUCCESS(done, status, WdfRequestRetrieveOutputBuffer(request, sizeof(OVPN_MP_START_VPN), (PVOID*)&addrOut, NULL));
        RtlCopyMemory(addrOut, addrIn, sizeof(OVPN_MP_START_VPN));
        *bytesReturned = sizeof(OVPN_MP_START_VPN);
    }

done:
    LOG_EXIT();

    return status;
}

// Adds one socket to a multi-socket server. Called once per socket; each gets the next id.
_Must_inspect_result_
_IRQL_requires_(PASSIVE_LEVEL)
_IRQL_requires_same_
static NTSTATUS
OvpnMPStartVPNV3(POVPN_DEVICE device, WDFREQUEST request, ULONG_PTR* bytesReturned)
{
    LOG_ENTER();

    NTSTATUS status;
    OvpnSocket* socket = NULL;
    UCHAR id = 0;

    POVPN_MP_START_VPN_V3 in = NULL;
    GOTO_IF_NOT_NT_SUCCESS(done, status, WdfRequestRetrieveInputBuffer(request, sizeof(OVPN_MP_START_VPN_V3), (PVOID*)&in, NULL));

    POVPN_MP_START_VPN_V3 out = NULL;
    GOTO_IF_NOT_NT_SUCCESS(done, status, WdfRequestRetrieveOutputBuffer(request, sizeof(OVPN_MP_START_VPN_V3), (PVOID*)&out, NULL));

    ADDRESS_FAMILY const af = in->ListenAddress.Addr4.sin_family;
    if ((af != AF_INET) && (af != AF_INET6)) {
        status = STATUS_INVALID_DEVICE_REQUEST;
        LOG_ERROR("Unknown address family in ListenAddress", TraceLoggingValue(af, "AF"));
        goto done;
    }

    if (in->Proto != OVPN_PROTO_UDP) {
        status = STATUS_NOT_SUPPORTED;
        LOG_ERROR("Only UDP sockets can be added", TraceLoggingValue((int)in->Proto, "proto"));
        goto done;
    }

    ULONG session = 0;
    GOTO_IF_NOT_NT_SUCCESS(done, status, OvpnSocketReserveId(device, &id, &session));

    status = OvpnSocketCreate(device, id, af, FALSE, (PSOCKADDR)&in->ListenAddress, NULL, 0,
        in->IPv6Only > 0 ? TRUE : FALSE, &socket);
    if (!NT_SUCCESS(status)) {
        LOG_ERROR("Socket create failed", TraceLoggingNTStatus(status, "status"), TraceLoggingValue(id, "id"));

        // it never received anything, so the id is free again at once
        OvpnSocketUnreserveId(device, id, session);
        goto done;
    }
    socket->Session = session;

    GOTO_IF_NOT_NT_SUCCESS(done, status, OvpnSocketInstall(device, socket));

    LOG_INFO("Socket added", TraceLoggingValue(id, "id"), TraceLoggingValue(af, "AF"));

    // in and out are the same system buffer
    out->SocketId = id;
    *bytesReturned = sizeof(OVPN_MP_START_VPN_V3);

done:
    // the slot holds it now, or nothing does and this closes it
    OvpnSocketRelease(socket);

    LOG_EXIT();

    return status;
}

NTSTATUS
OvpnNotifyEvent(POVPN_DEVICE device, WDFREQUEST request, _Out_ ULONG_PTR* bytesReturned) {
    LOG_ENTER();

    NTSTATUS status = STATUS_SUCCESS;

    *bytesReturned = 0;

    // do we have pending notifications?
    auto event = device->PendingNotificationsQueue.GetEvent();
    if (event != nullptr) {
        OVPN_NOTIFY_EVENT* evt;
        LOG_IF_NOT_NT_SUCCESS(status = WdfRequestRetrieveOutputBuffer(request, sizeof(OVPN_NOTIFY_EVENT), (PVOID*)&evt, nullptr));
        if (NT_SUCCESS(status)) {
            // METHOD_BUFFERED system buffers are not zero-initialised; field-by-field
            // copy leaves the 4-byte alignment hole between DelPeerReason and
            // FloatAddress as raw pool. Zero the whole struct first.
            RtlZeroMemory(evt, sizeof(*evt));
            evt->Cmd = event->Cmd;
            evt->PeerId = event->PeerId;
            evt->DelPeerReason = event->DelPeerReason;
            evt->FloatAddress = event->FloatAddress;
            *bytesReturned = sizeof(OVPN_NOTIFY_EVENT);
        }
        device->PendingNotificationsQueue.FreeEvent(event);
    }
    else {
        LOG_IF_NOT_NT_SUCCESS(WdfRequestForwardToIoQueue(request, device->PendingNotificationRequestsQueue));
        status = STATUS_PENDING;
    }

    LOG_EXIT();

    return status;
}

NTSTATUS
OvpnMPAddIRoute(POVPN_DEVICE device, WDFREQUEST request) {
    NTSTATUS status = STATUS_SUCCESS;

    POVPN_MP_IROUTE iroute = NULL;
    GOTO_IF_NOT_NT_SUCCESS(done, status, WdfRequestRetrieveInputBuffer(request, sizeof(OVPN_MP_IROUTE), (PVOID*)&iroute, NULL));

    auto peer = OvpnFindPeer(device, iroute->PeerId, FALSE);
    if (peer == nullptr) {
        LOG_ERROR("Peer not found", TraceLoggingValue(iroute->PeerId, "peer-id"));
        status = STATUS_INVALID_DEVICE_REQUEST;
        goto done;
    }

    if (iroute->IPv6) {
        LOG_INFO("Add IPV6 iroute", TraceLoggingValue(iroute->PeerId, "peer-id"),
            TraceLoggingIPv6Address(&iroute->Addr.Addr6, "network"),
            TraceLoggingValue(iroute->Netbits, "netbits"));

        if (iroute->Netbits < 0 || iroute->Netbits > 128) {
            LOG_ERROR("Invalid Netbits", TraceLoggingValue(iroute->Netbits, "netbits"));
            status = STATUS_INVALID_PARAMETER;
        }
        else {
            status = device->IRoutesIPV6.Insert(reinterpret_cast<UCHAR*>(&iroute->Addr.Addr6), iroute->Netbits, peer);
        }
    }
    else {
        LOG_INFO("Add IPV4 iroute", TraceLoggingValue(iroute->PeerId, "peer-id"),
            TraceLoggingIPv4Address(iroute->Addr.Addr4.S_un.S_addr, "network"),
            TraceLoggingValue(iroute->Netbits, "netbits"));

        if (iroute->Netbits < 0 || iroute->Netbits > 32) {
            LOG_ERROR("Invalid Netbits", TraceLoggingValue(iroute->Netbits, "netbits"));
            status = STATUS_INVALID_PARAMETER;
        }
        else {
            status = device->IRoutesIPV4.Insert(reinterpret_cast<UCHAR*>(&iroute->Addr.Addr4), iroute->Netbits, peer);
        }
    }

    if (peer != nullptr) {
        OvpnPeerCtxRelease(peer);
    }

done:
    return status;
}

NTSTATUS
OvpnMPDelIRoute(POVPN_DEVICE device, WDFREQUEST request) {
    NTSTATUS status = STATUS_SUCCESS;

    POVPN_MP_IROUTE iroute = NULL;
    GOTO_IF_NOT_NT_SUCCESS(done, status, WdfRequestRetrieveInputBuffer(request, sizeof(OVPN_MP_IROUTE), (PVOID*)&iroute, NULL));

    if (iroute->IPv6) {
        LOG_INFO("Delete IPV6 iroute", TraceLoggingIPv6Address(&iroute->Addr.Addr6, "network"),
            TraceLoggingValue(iroute->Netbits, "netbits"));

        status = device->IRoutesIPV6.Remove(reinterpret_cast<UCHAR*>(&iroute->Addr.Addr6), iroute->Netbits);
    }
    else {
        LOG_INFO("Delete IPV4 iroute", TraceLoggingIPv4Address(iroute->Addr.Addr4.S_un.S_addr, "network"),
            TraceLoggingValue(iroute->Netbits, "netbits"));

        status = device->IRoutesIPV4.Remove(reinterpret_cast<UCHAR*>(&iroute->Addr.Addr4), iroute->Netbits);
    }

done:
    return status;
}

EVT_WDF_IO_QUEUE_IO_DEVICE_CONTROL OvpnEvtIoDeviceControl;

_Use_decl_annotations_
VOID
OvpnEvtIoDeviceControl(WDFQUEUE queue, WDFREQUEST request, size_t outputBufferLength, size_t inputBufferLength, ULONG ioControlCode) {
    UNREFERENCED_PARAMETER(outputBufferLength);
    UNREFERENCED_PARAMETER(inputBufferLength);

    NTSTATUS status = STATUS_SUCCESS;

    POVPN_DEVICE device = OvpnGetDeviceContext(WdfIoQueueGetDevice(queue));

    ULONG_PTR bytesReturned = 0;

    if (!OvpnDeviceCheckMode(device->Mode, ioControlCode))
    {
        WdfRequestCompleteWithInformation(request, STATUS_INVALID_DEVICE_STATE, bytesReturned);
        return;
    }

    switch ((long)ioControlCode) {
    case OVPN_IOCTL_GET_STATS:
        status = OvpnPeerGetStats(device, request, &bytesReturned);
        break;

    case OVPN_IOCTL_NEW_PEER:
        status = OvpnPeerNew(device, request);
        break;

    case OVPN_IOCTL_DEL_PEER:
        status = OvpnStopVPN(device);
        break;

    case OVPN_IOCTL_START_VPN:
        status = OvpnPeerStartVPN(device);
        break;

    case OVPN_IOCTL_NEW_KEY:
        status = OvpnPeerNewKey(device, request);
        break;

    case OVPN_IOCTL_NEW_KEY_V2:
        status = OvpnPeerNewKeyV2(device, request);
        break;

    case OVPN_IOCTL_SWAP_KEYS:
        status = OvpnPeerSwapKeys(device);
        break;

    case OVPN_IOCTL_SET_PEER:
        status = OvpnPeerSet(device, request);
        break;

    case OVPN_IOCTL_GET_VERSION:
        status = OvpnGetVersion(request, &bytesReturned);
        break;

    case OVPN_IOCTL_SET_MODE:
        status = OvpnSetMode(device, request);
        break;

    case OVPN_IOCTL_MP_START_VPN:
        status = OvpnMPStartVPN(device, request, &bytesReturned);
        break;

    case OVPN_IOCTL_MP_START_VPN_V3:
        status = OvpnMPStartVPNV3(device, request, &bytesReturned);
        break;

    case OVPN_IOCTL_MP_STOP_SOCKET_V3:
    {
        POVPN_MP_STOP_SOCKET_V3 stop = NULL;
        status = WdfRequestRetrieveInputBuffer(request, sizeof(OVPN_MP_STOP_SOCKET_V3), (PVOID*)&stop, NULL);
        if (NT_SUCCESS(status)) {
            status = OvpnSocketStop(device, (ULONG)stop->SocketId);
        }
        break;
    }

    case OVPN_IOCTL_MP_NEW_PEER:
        status = OvpnMPPeerNew(device, request);
        break;

    case OVPN_IOCTL_MP_NEW_PEER_V3:
        status = OvpnMPPeerNewV3(device, request);
        break;

    case OVPN_IOCTL_MP_SET_PEER:
        status = OvpnMPPeerSet(device, request);
        break;

    case OVPN_IOCTL_NOTIFY_EVENT:
        status = OvpnNotifyEvent(device, request, &bytesReturned);
        break;

    case OVPN_IOCTL_MP_DEL_PEER:
        status = OvpnMPPeerDelete(device, request);
        break;

    case OVPN_IOCTL_MP_SWAP_KEYS:
        status = OvpnMPPeerSwapKeys(device, request);
        break;

    case OVPN_IOCTL_MP_ADD_IROUTE:
        status = OvpnMPAddIRoute(device, request);
        break;

    case OVPN_IOCTL_MP_DEL_IROUTE:
        status = OvpnMPDelIRoute(device, request);
        break;

    case OVPN_IOCTL_GET_PEER_STATS:
        status = OvpnPeerGetStatsV2(device, request, &bytesReturned);
        break;

    default:
        LOG_WARN("Unknown <ioControlCode>", TraceLoggingValue(ioControlCode, "ioControlCode"));
        status = STATUS_INVALID_DEVICE_REQUEST;
    }

    if (status != STATUS_PENDING) {
        WdfRequestCompleteWithInformation(request, status, bytesReturned);
    }
}

EVT_WDF_FILE_CLEANUP OvpnEvtFileCleanup;

_Use_decl_annotations_
VOID OvpnEvtFileCleanup(WDFFILEOBJECT fileObject) {
    LOG_ENTER();

    POVPN_DEVICE device = OvpnGetDeviceContext(WdfFileObjectGetDevice(fileObject));

    (VOID)OvpnStopVPN(device);

    if (device->Adapter != NULL) {
        OvpnAdapterSetLinkState(OvpnGetAdapterContext(device->Adapter), MediaConnectStateDisconnected);
    }

    LOG_EXIT();
}

EVT_WDF_DEVICE_CONTEXT_CLEANUP OvpnEvtDeviceCleanup;

_Use_decl_annotations_
VOID OvpnEvtDeviceCleanup(WDFOBJECT obj) {
    LOG_ENTER();

    OVPN_DEVICE* device = OvpnGetDeviceContext(obj);

    // A connect the transport has not given up on holds its socket open, and it can
    // keep retrying for minutes, so cancel before waiting rather than wait for that.
    // Under the lock the IRPs cannot go: a socket leaves the list before its IRP is.
    KIRQL kirql = ExAcquireSpinLockExclusive(&device->SpinLock);
    for (PLIST_ENTRY entry = device->Sockets.Flink; entry != &device->Sockets; entry = entry->Flink) {
        OvpnSocket* sock = CONTAINING_RECORD(entry, OvpnSocket, Link);
        if (sock->ConnectIrp != NULL) {
            LOG_INFO("Cancelling a connect still in flight");
            IoCancelIrp(sock->ConnectIrp);
        }
    }
    ExReleaseSpinLockExclusive(&device->SpinLock, kirql);

    // Nothing below may run, and this image may not go, while WSK still holds a socket
    // of ours: it would call back into code that is no longer there.
    ExWaitForRundownProtectionRelease(&device->SocketRundown);

    OvpnRxWorkersStop(&device->RxWorkers);

    OvpnTxBufferPoolDelete((OVPN_BUFFER_POOL)device->TxBufferPool);
    OvpnRxBufferPoolDelete((OVPN_BUFFER_POOL)device->RxBufferPool);

    OvpnBufferQueueDelete(device->ControlRxBufferQueue);
    OvpnBufferQueueDelete(device->DataRxBufferQueue);

    KIRQL irql = ExAcquireSpinLockExclusive(&device->SpinLock);
    device->Adapter = WDF_NO_HANDLE;
    ExReleaseSpinLockExclusive(&device->SpinLock, irql);

    // OvpnCryptoUninitAlgHandles called outside of lock because
    // it requires PASSIVE_LEVEL.
    OvpnCryptoUninitAlgHandles(device->AesAlgHandle, device->ChachaAlgHandle, device->HkdfAlgHandle);

    // delete control device if there are no devices left
    POVPN_DRIVER driverCtx = OvpnGetDriverContext(WdfGetDriver());
    LONG deviceCount = InterlockedDecrement(&driverCtx->DeviceCount);
    LOG_INFO("Device count", TraceLoggingValue(deviceCount, "deviceCount"));
    if ((deviceCount == 0) && (driverCtx->ControlDevice != NULL)) {
        LOG_INFO("Delete control device");
        WdfObjectDelete(driverCtx->ControlDevice);
        driverCtx->ControlDevice = NULL;
    }
    LOG_EXIT();
}

EVT_WDF_DEVICE_PREPARE_HARDWARE OvpnEvtDevicePrepareHardware;
EVT_WDF_DEVICE_RELEASE_HARDWARE OvpnEvtDeviceReleaseHardware;
_No_competing_thread_ EVT_WDF_DEVICE_D0_ENTRY OvpnEvtDeviceD0Entry;
_No_competing_thread_ EVT_WDF_DEVICE_D0_EXIT OvpnEvtDeviceD0Exit;

_Use_decl_annotations_
NTSTATUS
OvpnEvtDevicePrepareHardware(_In_ WDFDEVICE wdfDevice, _In_ WDFCMRESLIST resourcesRaw, _In_ WDFCMRESLIST resourcesTranslated)
{
    UNREFERENCED_PARAMETER(wdfDevice);
    UNREFERENCED_PARAMETER(resourcesRaw);
    UNREFERENCED_PARAMETER(resourcesTranslated);

    LOG_ENTER();
    LOG_EXIT();
    return STATUS_SUCCESS;
}

_Use_decl_annotations_
NTSTATUS
OvpnEvtDeviceReleaseHardware(_In_ WDFDEVICE wdfDevice, _In_ WDFCMRESLIST resourcesTranslated)
{
    UNREFERENCED_PARAMETER(wdfDevice);
    UNREFERENCED_PARAMETER(resourcesTranslated);

    LOG_ENTER();
    LOG_EXIT();
    return STATUS_SUCCESS;
}

_Use_decl_annotations_
NTSTATUS
OvpnEvtDeviceD0Entry(_In_ WDFDEVICE wdfDevice, WDF_POWER_DEVICE_STATE previousState)
{
    UNREFERENCED_PARAMETER(wdfDevice);

    LOG_ENTER(TraceLoggingUInt32(previousState, "PreviousState"));

    LOG_EXIT();

    return STATUS_SUCCESS;
}

_Use_decl_annotations_
NTSTATUS
OvpnEvtDeviceD0Exit(_In_ WDFDEVICE Device, _In_ WDF_POWER_DEVICE_STATE TargetState)
{
    UNREFERENCED_PARAMETER(Device);

    LOG_ENTER(TraceLoggingUInt32(TargetState, "TargetState"));

    LOG_EXIT();
    return STATUS_SUCCESS;
}

EVT_WDF_DRIVER_DEVICE_ADD OvpnEvtDeviceAdd;

_Use_decl_annotations_
NTSTATUS
OvpnEvtDeviceAdd(WDFDRIVER wdfDriver, PWDFDEVICE_INIT deviceInit) {
    UNREFERENCED_PARAMETER(wdfDriver);

    LOG_ENTER();

    // make sure only one app can access driver at time
    WdfDeviceInitSetExclusive(deviceInit, TRUE);

    WDF_FILEOBJECT_CONFIG fileConfig;
    WDF_FILEOBJECT_CONFIG_INIT(&fileConfig, WDF_NO_EVENT_CALLBACK, WDF_NO_EVENT_CALLBACK, OvpnEvtFileCleanup);

    WdfDeviceInitSetFileObjectConfig(deviceInit, &fileConfig, WDF_NO_OBJECT_ATTRIBUTES);

    DECLARE_CONST_UNICODE_STRING(symLink, L"\\DosDevices\\ovpn-dco");

    // security descriptor for the device object, see below
    DECLARE_CONST_UNICODE_STRING(deviceSddl, L"D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGWGX;;;WD)(A;;GRGX;;;RC)");

    NTSTATUS status;
    GOTO_IF_NOT_NT_SUCCESS(done, status, NetDeviceInitConfig(deviceInit));

    WDF_PNPPOWER_EVENT_CALLBACKS pnpPowerCallbacks;
    WDF_PNPPOWER_EVENT_CALLBACKS_INIT(&pnpPowerCallbacks);
    pnpPowerCallbacks.EvtDevicePrepareHardware = OvpnEvtDevicePrepareHardware;
    pnpPowerCallbacks.EvtDeviceReleaseHardware = OvpnEvtDeviceReleaseHardware;
    pnpPowerCallbacks.EvtDeviceD0Entry = OvpnEvtDeviceD0Entry;
    pnpPowerCallbacks.EvtDeviceD0Exit = OvpnEvtDeviceD0Exit;
    WdfDeviceInitSetPnpPowerEventCallbacks(deviceInit, &pnpPowerCallbacks);

    // Without an explicit security descriptor the framework creates the device with
    // IoCreateDevice() and it inherits the security of the PDO, which on some systems
    // is admin-only and then denies CreateFile() from a non-elevated openvpn.exe.
    //
    // This is what the device object gets by default on a system where opening it
    // works, so the only thing that changes is that the descriptor is now ours
    // instead of inherited. The SDDL_DEVOBJ_* constants are deliberately avoided:
    // the closest one also drops DELETE/WRITE_DAC/WRITE_OWNER for Administrators.
    //
    // A security descriptor can only be attached to a named device object and
    // NetAdapterCx does not name the FDO, hence FILE_AUTOGENERATED_DEVICE_NAME.
    WdfDeviceInitSetCharacteristics(deviceInit, FILE_AUTOGENERATED_DEVICE_NAME, TRUE);
    GOTO_IF_NOT_NT_SUCCESS(done, status, WdfDeviceInitAssignSDDLString(deviceInit, &deviceSddl));

    WDF_OBJECT_ATTRIBUTES objAttributes;
    WDF_OBJECT_ATTRIBUTES_INIT_CONTEXT_TYPE(&objAttributes, OVPN_DEVICE);
    // BCryptOpenAlgorithmProvider with BCRYPT_PROV_DISPATCH returns STATUS_NOT_SUPPORTED if sync scope is WdfSynchronizationScopeDevice
    objAttributes.SynchronizationScope = WdfSynchronizationScopeNone;
    objAttributes.EvtCleanupCallback = OvpnEvtDeviceCleanup;

    WDFDEVICE wdfDevice;
    GOTO_IF_NOT_NT_SUCCESS(done, status, WdfDeviceCreate(&deviceInit, &objAttributes, &wdfDevice));

    // Before anything that can fail: from here on a failure deletes the device, and
    // the cleanup that runs then walks these.
    ExInitializeRundownProtection(&OvpnGetDeviceContext(wdfDevice)->SocketRundown);
    InitializeListHead(&OvpnGetDeviceContext(wdfDevice)->Sockets);
    KeInitializeEvent(&OvpnGetDeviceContext(wdfDevice)->SocketClosedEvent, NotificationEvent, FALSE);

    POVPN_DRIVER driverCtx = OvpnGetDriverContext(WdfGetDriver());
    InterlockedIncrement(&driverCtx->DeviceCount);

    LOG_INFO("Device count", TraceLoggingValue(driverCtx->DeviceCount, "count"));

    if (driverCtx->DeviceCount == 1)
    {
        // create non-exclusive control device to get the version information
        GOTO_IF_NOT_NT_SUCCESS(done, status, OvpnCreateControlDevice(wdfDriver));
    }

    // this will fail if one device has already been created but that's ok, since
    // openvpn2/3 accesses devices via Device Interface GUID, and symlink is used only by test client.
    LOG_IF_NOT_NT_SUCCESS(WdfDeviceCreateSymbolicLink(wdfDevice, &symLink));

    UNICODE_STRING referenceString;
    RtlInitUnicodeString(&referenceString, L"ovpn-dco");
    GOTO_IF_NOT_NT_SUCCESS(done, status, WdfDeviceCreateDeviceInterface(wdfDevice, &GUID_DEVINTERFACE_NET, &referenceString));

    // create main queue which handles reads/writes from userspace
    WDF_IO_QUEUE_CONFIG queueConfig;
    WDF_IO_QUEUE_CONFIG_INIT_DEFAULT_QUEUE(&queueConfig, WdfIoQueueDispatchSequential);
    queueConfig.EvtIoRead = OvpnEvtIoRead;
    queueConfig.EvtIoWrite = OvpnEvtIoWrite;
    queueConfig.EvtIoDeviceControl = OvpnEvtIoDeviceControl;
    GOTO_IF_NOT_NT_SUCCESS(done, status, WdfIoQueueCreate(wdfDevice, &queueConfig, WDF_NO_OBJECT_ATTRIBUTES, WDF_NO_HANDLE));

    POVPN_DEVICE device = OvpnGetDeviceContext(wdfDevice);
    device->WdfDevice = wdfDevice;

    // create manual pending queue which handles async reads
    WDF_IO_QUEUE_CONFIG_INIT(&queueConfig, WdfIoQueueDispatchManual);
    GOTO_IF_NOT_NT_SUCCESS(done, status, WdfIoQueueCreate(wdfDevice, &queueConfig, WDF_NO_OBJECT_ATTRIBUTES, &device->PendingReadsQueue));

    // create manual pending queue which handles async writes
    WDF_IO_QUEUE_CONFIG_INIT(&queueConfig, WdfIoQueueDispatchManual);
    GOTO_IF_NOT_NT_SUCCESS(done, status, WdfIoQueueCreate(wdfDevice, &queueConfig, WDF_NO_OBJECT_ATTRIBUTES, &device->PendingWritesQueue));

    // create manual pending queue which handles async NewPeer requests (when proto is TCP, connect is async)
    WDF_IO_QUEUE_CONFIG_INIT(&queueConfig, WdfIoQueueDispatchManual);
    GOTO_IF_NOT_NT_SUCCESS(done, status, WdfIoQueueCreate(wdfDevice, &queueConfig, WDF_NO_OBJECT_ATTRIBUTES, &device->PendingNewPeerQueue));

    // create manual queue which handles userspace notification requests
    WDF_IO_QUEUE_CONFIG_INIT(&queueConfig, WdfIoQueueDispatchManual);
    GOTO_IF_NOT_NT_SUCCESS(done, status, WdfIoQueueCreate(wdfDevice, &queueConfig, WDF_NO_OBJECT_ATTRIBUTES, &device->PendingNotificationRequestsQueue));

    InitializeListHead(&device->PktHeld);

    GOTO_IF_NOT_NT_SUCCESS(done, status, OvpnTxBufferPoolCreate(&device->TxBufferPool, device, &device->TxDataInFlight));
    GOTO_IF_NOT_NT_SUCCESS(done, status, OvpnRxBufferPoolCreate(&device->RxBufferPool));

    GOTO_IF_NOT_NT_SUCCESS(done, status, OvpnBufferQueueCreate(&device->ControlRxBufferQueue));
    GOTO_IF_NOT_NT_SUCCESS(done, status, OvpnBufferQueueCreate(&device->DataRxBufferQueue));

    OvpnRxWorkersInitialize(&device->RxWorkers, device);

    // constructors are not called for the members of WDF object context, so we use Init() method
    device->PendingNotificationsQueue.Init();
    device->IRoutesIPV4.Init(FALSE);
    device->IRoutesIPV6.Init(TRUE);

    GOTO_IF_NOT_NT_SUCCESS(done, status, OvpnCryptoInitAlgHandles(&device->AesAlgHandle, &device->ChachaAlgHandle, &device->HkdfAlgHandle));

    // Initialize peers tables
    RtlInitializeGenericTable(&device->Peers, OvpnPeerCompareByPeerIdRoutine, OvpnPeerAllocateRoutine, OvpnPeerFreeRoutine, NULL);
    RtlInitializeGenericTable(&device->PeersByRxId, OvpnPeerCompareByRxIdRoutine, OvpnPeerAllocateRoutine, OvpnPeerFreeRoutine, NULL);
    RtlInitializeGenericTable(&device->PeersByVpn4, OvpnPeerCompareByVPN4Routine, OvpnPeerAllocateRoutine, OvpnPeerFreeRoutine, NULL);
    RtlInitializeGenericTable(&device->PeersByVpn6, OvpnPeerCompareByVPN6Routine, OvpnPeerAllocateRoutine, OvpnPeerFreeRoutine, NULL);
    RtlInitializeGenericTable(&device->PeersByTransport, OvpnPeerCompareByTransportRoutine, OvpnPeerAllocateRoutine, OvpnPeerFreeRoutine, NULL);

    LOG_IF_NOT_NT_SUCCESS(status = OvpnAdapterCreate(device));
done:
    LOG_EXIT();

    return status;
}

NTSTATUS
OvpnDeviceNotifyPeerDel(POVPN_DEVICE device, INT32 peerId, OVPN_DEL_PEER_REASON reason)
{
    NTSTATUS status;
    WDFREQUEST request;
    status = WdfIoQueueRetrieveNextRequest(device->PendingNotificationRequestsQueue, &request);
    if (!NT_SUCCESS(status)) {
        LOG_INFO("Adding del peer notification to the queue", TraceLoggingValue(peerId, "peer-id"),
            TraceLoggingValue(OvpnPeerGetDelReasonString(reason), "reason"));
        return device->PendingNotificationsQueue.AddDelPeerEvent(peerId, reason);
    }
    else {
        LOG_INFO("Notify userspace about deleted peer", TraceLoggingValue(peerId, "peer-id"),
            TraceLoggingValue(OvpnPeerGetDelReasonString(reason), "reason"));
        OVPN_NOTIFY_EVENT* evt;
        ULONG_PTR bytesSent = 0;
        LOG_IF_NOT_NT_SUCCESS(status = WdfRequestRetrieveOutputBuffer(request, sizeof(OVPN_NOTIFY_EVENT), (PVOID*)&evt, nullptr));
        if (NT_SUCCESS(status)) {
            // FillDelPeerEvent zeroes the METHOD_BUFFERED system buffer before
            // writing the three meaningful fields, so the unused FloatAddress
            // and alignment padding don't leak non-paged pool to user mode.
            NotifyQueue::FillDelPeerEvent(evt, peerId, reason);
            bytesSent = sizeof(OVPN_NOTIFY_EVENT);
        }
        WdfRequestCompleteWithInformation(request, status, bytesSent);
        return status;
    }
}

NTSTATUS
OvpnDeviceNotifyPeerFloat(POVPN_DEVICE device, INT32 peerId, PSOCKADDR floatAddr)
{
    NTSTATUS status;
    WDFREQUEST request;
    status = WdfIoQueueRetrieveNextRequest(device->PendingNotificationRequestsQueue, &request);
    if (!NT_SUCCESS(status)) {
        LOG_INFO("Adding float peer notification to the queue", TraceLoggingValue(peerId, "peer-id"));
        return device->PendingNotificationsQueue.AddFloatEvent(peerId, floatAddr);
    }
    else {
        LOG_INFO("Notify userspace about floated peer", TraceLoggingValue(peerId, "peer-id"));
        OVPN_NOTIFY_EVENT* evt;
        ULONG_PTR bytesSent = 0;
        LOG_IF_NOT_NT_SUCCESS(status = WdfRequestRetrieveOutputBuffer(request, sizeof(OVPN_NOTIFY_EVENT), (PVOID*)&evt, nullptr));
        if (NT_SUCCESS(status)) {
            NotifyQueue::FillFloatPeerEvent(evt, peerId, floatAddr);
            bytesSent = sizeof(OVPN_NOTIFY_EVENT);
        }
        WdfRequestCompleteWithInformation(request, status, bytesSent);
        return status;
    }
}