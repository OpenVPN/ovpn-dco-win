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

#include <ntddk.h>
#include <wsk.h>

#include "adapter.h"
#include "crypto.h"
#include "driver.h"
#include "mss.h"
#include "trace.h"
#include "rxqueue.h"
#include "rxworkers.h"
#include "timer.h"
#include "socket.h"
#include "peer.h"

// how often OvpnSocketSyncOp logs while a WSK operation stays pending
#define OVPN_SOCKET_SYNC_OP_WARN_INTERVAL_SEC 10

_Must_inspect_result_
_IRQL_requires_(PASSIVE_LEVEL)
static NTSTATUS OvpnSocketClose(_In_opt_ PWSK_SOCKET socket);

IO_COMPLETION_ROUTINE OvpnSocketSyncOpCompletionRoutine;

_Use_decl_annotations_
NTSTATUS
OvpnSocketSyncOpCompletionRoutine(PDEVICE_OBJECT reserved, PIRP irp, PVOID context)
{
    UNREFERENCED_PARAMETER(reserved);
    UNREFERENCED_PARAMETER(irp);

    if (context != NULL)
        KeSetEvent((PKEVENT)context, IO_NO_INCREMENT, FALSE);

    return STATUS_MORE_PROCESSING_REQUIRED;
}

template <class OP, class SUCCESS>
__forceinline static NTSTATUS
_Must_inspect_result_
_IRQL_requires_(PASSIVE_LEVEL)
OvpnSocketSyncOp(_In_z_ CHAR* opName, OP op, SUCCESS success)
{
    PIRP irp; // used for async completion
    KEVENT event; // used to wait for pending create operation
    NTSTATUS status;

    KeInitializeEvent(&event, NotificationEvent, FALSE);

    irp = IoAllocateIrp(1, FALSE);
    if (!irp) {
        LOG_ERROR("IoAllocateIrp failed");
        status = STATUS_INSUFFICIENT_RESOURCES;
        goto done;
    }

    IoSetCompletionRoutine(irp, OvpnSocketSyncOpCompletionRoutine, &event, TRUE, TRUE, TRUE);

    status = op(irp);
    if (!NT_SUCCESS(status)) {
        LOG_ERROR("<op> failed with status <status>", TraceLoggingValue(opName, "op"), TraceLoggingNTStatus(status, "status"));
        IoFreeIrp(irp);
        goto done;
    }

    if (status == STATUS_PENDING) {
        // Wait in bounded slices and log while the operation stays pending, so a
        // WSK call that never completes shows up in the trace instead of silently
        // wedging the calling thread (see issue #142). We never give up on the
        // wait: the IRP and the event live on this stack and belong to WSK until
        // it completes them.
        LARGE_INTEGER slice;
        slice.QuadPart = -10LL * 1000 * 1000 * OVPN_SOCKET_SYNC_OP_WARN_INTERVAL_SEC; // relative, 100ns units
        ULONG pendingSec = 0;
        while (KeWaitForSingleObject(&event, Executive, KernelMode, FALSE, &slice) == STATUS_TIMEOUT) {
            pendingSec += OVPN_SOCKET_SYNC_OP_WARN_INTERVAL_SEC;
            LOG_WARN("<op> still pending after <sec> seconds", TraceLoggingValue(opName, "op"), TraceLoggingValue(pendingSec, "sec"));
        }
        if (pendingSec != 0) {
            LOG_WARN("<op> completed after <sec>+ seconds", TraceLoggingValue(opName, "op"), TraceLoggingValue(pendingSec, "sec"));
        }
        status = irp->IoStatus.Status;
        if (!NT_SUCCESS(status)) {
            LOG_ERROR("<op> error after wait, irp->IoStatus.status = <status>", TraceLoggingValue(opName, "op"), TraceLoggingNTStatus(status, "status"));
            IoFreeIrp(irp);
            goto done;
        }
    }

    success(irp);

    IoFreeIrp(irp);

done:
    return status;
}

static
VOID
OvpnSocketControlPacketReceived(_In_ OvpnSocket* sock, _In_reads_(len) PUCHAR buf, SIZE_T len, _In_opt_ PSOCKADDR remote,
    _In_opt_ const OVPN_LOCAL_ADDR* local)
{
    POVPN_DEVICE device = sock->Device;
    SIZE_T hdrLen = 0, totalLen = len;
    PVOID hdr = remote;
    OVPN_MP_CONTROL_HDR_V3 hdrV3;

    // in UDP and MP mode we prepend CC packet with remote sockaddr before pushing it to userspace
    if (device->Mode == OVPN_MODE_MP && remote != NULL) {
        switch (remote->sa_family) {
        case AF_INET:
            hdrLen = sizeof(SOCKADDR_IN);
            break;

        case AF_INET6:
            hdrLen = sizeof(SOCKADDR_IN6);
            break;

        default:
            LOG_ERROR("Invalid remote address family", TraceLoggingValue(remote->sa_family, "AF"));
            InterlockedIncrementNoFence(&device->Stats.LostInControlPackets);
            return;
        }

        // a multi-socket server also learns which socket it came in on
        if (sock->MultiSocket) {
            RtlZeroMemory(&hdrV3, sizeof(hdrV3));
            RtlCopyMemory(&hdrV3.Remote, remote, hdrLen);
            hdrV3.SocketId = sock->Id;
            if ((local != NULL) && (local->Family == AF_INET)) {
                hdrV3.Local.Ipv4.sin_family = AF_INET;
                hdrV3.Local.Ipv4.sin_addr = local->IPv4;
            }
            else if ((local != NULL) && (local->Family == AF_INET6)) {
                hdrV3.Local.Ipv6.sin6_family = AF_INET6;
                hdrV3.Local.Ipv6.sin6_addr = local->IPv6;
                hdrV3.Local.Ipv6.sin6_scope_id = local->IfIndex;
            }
            hdr = &hdrV3;
            hdrLen = sizeof(hdrV3);
        }

        totalLen += hdrLen;
    }

    // fast path: hand the packet to a parked read; no lock needed, we queue nothing
    WDFREQUEST request;
    NTSTATUS status = WdfIoQueueRetrieveNextRequest(device->PendingReadsQueue, &request);
    if (NT_SUCCESS(status)) {
        // service IO request right away
        PVOID readBuffer;
        size_t readBufferLength;

        ULONG_PTR bytesSent = totalLen;

        LOG_IF_NOT_NT_SUCCESS(status = WdfRequestRetrieveOutputBuffer(request, totalLen, &readBuffer, &readBufferLength));
        if (NT_SUCCESS(status)) {

            if (hdrLen > 0) {
                // prepend with the header
                RtlCopyMemory(readBuffer, hdr, hdrLen);
            }

            // copy control packet payload
            RtlCopyMemory((PCHAR)readBuffer + hdrLen, buf, totalLen - hdrLen);

            InterlockedIncrementNoFence(&device->Stats.ReceivedControlPackets);
        } else {
            InterlockedIncrementNoFence(&device->Stats.LostInControlPackets);

            if (status == STATUS_BUFFER_TOO_SMALL) {
                LOG_ERROR("Buffer too small, packet len <pktlen>, buf len <buflen>",
                    TraceLoggingValue(totalLen, "pktlen"), TraceLoggingValue(readBufferLength, "buflen"));
            }

            bytesSent = 0;
        }

        WdfRequestCompleteWithInformation(request, status, bytesSent);

        return;
    }

    OVPN_RX_BUFFER* buffer;

    // fetch buffer
    if (!NT_SUCCESS(OvpnRxBufferPoolGet(device->RxBufferPool, &buffer))) {
        LOG_ERROR("RxBufferPool exhausted");
        InterlockedIncrementNoFence(&device->Stats.LostInControlPackets);
        return;
    }

    if (totalLen > OVPN_SOCKET_RX_PACKET_BUFFER_SIZE) {
        LOG_ERROR("Buffer too small, packet len <pktlen>, buf len <buflen>",
            TraceLoggingValue(totalLen, "pktlen"), TraceLoggingValue(sizeof(buffer->Data), "buflen"));

        OvpnRxBufferPoolPut(buffer);
        return;
    }

    if (hdrLen > 0) {
        // prepend with the header
        RtlCopyMemory(OvpnBufferPut(buffer, hdrLen), hdr, hdrLen);
    }

    // copy control packet payload
    RtlCopyMemory(OvpnBufferPut(buffer, len), buf, len);

    // paired with OvpnEvtIoRead(): the retrieve and enqueue must be atomic against it
    KIRQL irql = ExAcquireSpinLockExclusive(&device->ControlRxLock);
    status = WdfIoQueueRetrieveNextRequest(device->PendingReadsQueue, &request);
    if (!NT_SUCCESS(status)) {
        // enqueue buffer, it will be dequeued when read request arrives
        OvpnBufferQueueEnqueue(device->ControlRxBufferQueue, &buffer->QueueListEntry);
    }
    ExReleaseSpinLockExclusive(&device->ControlRxLock, irql);

    if (NT_SUCCESS(status)) {
        LOG_INFO("Serving a read request that raced control packet queueing");

        OvpnCompleteReadFromRxBuffer(device, request, buffer);
    }
}

static
VOID OvpnSocketDataPacketReceived(_In_ OvpnSocket* sock, UINT32 peerId, _In_reads_(len) PUCHAR cipherTextBuf, SIZE_T len, BOOLEAN dpc,
    _In_opt_ PSOCKADDR remoteAddr, _In_opt_ const OVPN_LOCAL_ADDR* local)
{
    POVPN_DEVICE device = sock->Device;

    InterlockedExchangeAddNoFence64(&device->Stats.TransportBytesReceived, len);

    OvpnPeerContext* peer = OvpnFindPeerByRxId(device, sock, peerId, dpc);
    if (peer == nullptr) {
        LOG_WARN("Peer not found", TraceLoggingValue(peerId, "peerId"));
        InterlockedIncrementNoFence(&device->Stats.LostInDataPackets);
        return;
    }

    InterlockedExchangeAddNoFence64(&peer->LinkRxBytes, len);

    // written only when it moves, so the transmit side reading it keeps its copy
    ULONG const processor = KeGetCurrentProcessorNumberEx(NULL);
    ULONG const was = ReadULongNoFence(&peer->RxProcessor);
    if (processor != was) {
        WriteULongNoFence(&peer->RxProcessor, processor);

        // on the 1st, 2nd, 4th... move, so a peer that flaps cannot flood the log; a lost
        // count from two cores racing only shifts which moves are logged
        ULONG const moves = ++peer->RxProcessorMoves;
        if ((moves & (moves - 1)) == 0) {
            LOG_INFO("Peer receive core", TraceLoggingValue(peerId, "peerId"), TraceLoggingValue(was, "was"),
                     TraceLoggingValue(processor, "now"), TraceLoggingValue(moves, "moves"));
        }
    }

    OVPN_RX_BUFFER* buffer;

    // fetch buffer, decrypted in place
    NTSTATUS status = OvpnRxBufferPoolGet(device->RxBufferPool, &buffer);
    if (!NT_SUCCESS(status)) {
        LOG_ERROR("RxBufferPool exhausted");
        InterlockedIncrementNoFence(&device->Stats.LostInDataPackets);
        OvpnPeerCtxRelease(peer);
        return;
    }

    // the indication is gone when this returns, so the ciphertext and address are copied
    RtlCopyMemory(OvpnBufferPut(buffer, len), cipherTextBuf, len);
    buffer->Peer = peer;

    buffer->Remote.si_family = AF_UNSPEC;
    if ((remoteAddr != nullptr) && (device->Mode == OVPN_MODE_MP)) {
        if (remoteAddr->sa_family == AF_INET) {
            RtlCopyMemory(&buffer->Remote, remoteAddr, sizeof(SOCKADDR_IN));
        }
        else if (remoteAddr->sa_family == AF_INET6) {
            RtlCopyMemory(&buffer->Remote, remoteAddr, sizeof(SOCKADDR_IN6));
        }
    }

    buffer->Local.Family = AF_UNSPEC;
    if (local != NULL) {
        buffer->Local = *local;
    }

    if (!OvpnRxWorkersSubmit(&device->RxWorkers, buffer)) {
        InterlockedIncrementNoFence(&device->Stats.LostInDataPackets);
        buffer->Peer = NULL;
        OvpnRxBufferPoolPut(buffer);
        OvpnPeerCtxRelease(peer);
    }
}

_Use_decl_annotations_
VOID
OvpnSocketDataPacketDecrypt(OVPN_RX_BUFFER* buffer)
{
    OvpnPeerContext* peer = buffer->Peer;
    UCHAR keyId = OvpnCryptoKeyIdExtract(buffer->Data[0]);

    // shared: workers decrypt with one key at once
    KIRQL kirql = ExAcquireSpinLockShared(&peer->RxLock);

    OvpnCryptoRxContext* rx = &peer->CryptoContext.Rx;
    SIZE_T len = buffer->Len;

    NTSTATUS status = OvpnCryptoDecrypt(rx, keyId, buffer->Data, len, buffer->Data, &buffer->CryptoResult);
    if (NT_SUCCESS(status)) {
        const OvpnCryptoPacketLayout layout = rx->Layout;

        OvpnBufferTrim(buffer, len - layout.TailLen);
        OvpnBufferPull(buffer, layout.FrontLen);
    }

    ExReleaseSpinLockShared(&peer->RxLock, kirql);

    buffer->DecryptStatus = status;
}

_Use_decl_annotations_
VOID
OvpnSocketDataPacketDeliver(OVPN_DEVICE* device, OVPN_RX_BUFFER* buffer)
{
    OvpnPeerContext* peer = buffer->Peer;
    buffer->Peer = NULL;

    NTSTATUS status = buffer->DecryptStatus;
    UINT16 peerEpoch = 0;
    UINT16 mss = 0;
    KIRQL kirql;

    if (NT_SUCCESS(status)) {
        OvpnCryptoRxContext* rx = &peer->CryptoContext.Rx;

        // Shared is enough for the replay window: deliveries are one at a time. Moving to
        // a newer epoch replaces keys that workers may be decrypting with, so it is not.
        kirql = ExAcquireSpinLockShared(&peer->RxLock);
        status = OvpnCryptoDecryptAccept(rx, &buffer->CryptoResult, FALSE, &peerEpoch);
        mss = peer->MSS;
        ExReleaseSpinLockShared(&peer->RxLock, kirql);

        if (status == STATUS_RETRY) {
            kirql = ExAcquireSpinLockExclusive(&peer->RxLock);
            status = OvpnCryptoDecryptAccept(rx, &buffer->CryptoResult, TRUE, &peerEpoch);
            ExReleaseSpinLockExclusive(&peer->RxLock, kirql);
        }
    }

    if (peerEpoch != 0) {
        // the peer moved to a newer epoch; follow with our send key, after RxLock is released
        kirql = ExAcquireSpinLockExclusive(&peer->TxLock);
        OvpnCryptoFollowPeerEpoch(&peer->CryptoContext.Tx, buffer->CryptoResult.KeyId, peerEpoch);
        ExReleaseSpinLockExclusive(&peer->TxLock, kirql);
    }

    // decrypt or replay check failed - don't proceed
    if (!NT_SUCCESS(status)) {
        OvpnRxBufferPoolPut(buffer);
        OvpnPeerCtxRelease(peer);
        return;
    }

    OvpnTimerResetRecv(peer->Timer);

    // check if peer has floated
    if ((buffer->Remote.si_family != AF_UNSPEC) && (device->Mode == OVPN_MODE_MP)) {
        LOG_IF_NOT_NT_SUCCESS(status = OvpnPeerHandleFloat(device, peer, (PSOCKADDR)&buffer->Remote, TRUE));

        // don't inject packet into OS if float denied
        if (!NT_SUCCESS(status)) {

            // return plaintext buffer back to the pool
            OvpnRxBufferPoolPut(buffer);

            OvpnPeerCtxRelease(peer);
            return;
        }
    }

    // answer from the address it came to
    if (buffer->Local.Family != AF_UNSPEC) {
        OvpnPeerSetLocal(peer, &buffer->Local);
    }

    // ping packet?
    if (OvpnTimerIsKeepaliveMessage(buffer->Data, buffer->Len)) {
        LOG_INFO("Ping received", TraceLoggingValue(peer->PeerId, "peer-id"));

        // no need to inject ping packet into OS, return buffer to the pool
        OvpnRxBufferPoolPut(buffer);
    }
    else {
        BOOLEAN drop = TRUE;
        OvpnPeerContext* lookup_peer = NULL;

        if (OvpnMssIsIPv4(buffer->Data, buffer->Len)) {
            // perform Reverse Path Filtering
            auto addr = ((IPV4_HEADER*)(buffer->Data))->SourceAddress;
            lookup_peer = OvpnFindPeerVPN4(device, addr, TRUE);
            if (lookup_peer == nullptr) {
                lookup_peer = device->IRoutesIPV4.Find(reinterpret_cast<UCHAR*>(&addr));
            }
            if (lookup_peer == peer) {
                drop = FALSE;
                OvpnMssDoIPv4(buffer->Data, buffer->Len, mss);
            }
        }
        else if (OvpnMssIsIPv6(buffer->Data, buffer->Len)) {
            // perform Reverse Path Filtering
            auto addr = ((IPV6_HEADER*)(buffer->Data))->SourceAddress;
            lookup_peer = OvpnFindPeerVPN6(device, addr, TRUE);
            if (lookup_peer == nullptr) {
                lookup_peer = device->IRoutesIPV6.Find(reinterpret_cast<UCHAR*>(&addr));
            }
            if (lookup_peer == peer) {
                drop = FALSE;
                OvpnMssDoIPv6(buffer->Data, buffer->Len, mss);
            }
        }

        if (lookup_peer) {
            OvpnPeerCtxRelease(lookup_peer);
        }

        if (!drop) {
            // enqueue plaintext buffer, it will be dequeued by NetAdapter RX datapath
            OvpnBufferQueueEnqueue(device->DataRxBufferQueue, &buffer->QueueListEntry);

            InterlockedExchangeAddNoFence64(&peer->VpnRxBytes, buffer->Len);

            OvpnAdapterNotifyRx(device->Adapter);
        } else {
            // packet is dropped due to RPF, return buffer to the pool
            OvpnRxBufferPoolPut(buffer);
        }
    }

    OvpnPeerCtxRelease(peer);
}

VOID
OvpnSocketProcessIncomingPacket(_In_ OvpnSocket* sock, _In_reads_(packetLength) PUCHAR buf, SIZE_T packetLength, BOOLEAN irqlDispatch,
    _In_opt_ PSOCKADDR remoteAddr, _In_opt_ const OVPN_LOCAL_ADDR* local)
{
    if (packetLength < OVPN_DATA_V2_LEN) {
        LOG_ERROR("Packet too short", TraceLoggingValue(packetLength, "len"));
        return;
    }

    UCHAR op = RtlUlongByteSwap(*(ULONG*)(buf)) >> 24;
    if (OvpnCryptoOpcodeExtract(op) == OVPN_OP_DATA_V2) {
        UINT32 peerId = RtlUlongByteSwap(*(ULONG*)(buf)) & OVPN_PEER_ID_MASK;
        OvpnSocketDataPacketReceived(sock, peerId, buf, packetLength, irqlDispatch, remoteAddr, local);
    }
    else {
        OvpnSocketControlPacketReceived(sock, buf, packetLength, remoteAddr, local);
    }
}

// Our receive callbacks run on the NIC's receive thread: note its processor, so our queue threads
// can be kept off it (OvpnRxQueueHoldHome). Written only when it changes, as this runs per receive.
static
VOID
OvpnSocketNoteNicCpu(_In_ POVPN_DEVICE device)
{
    LONG const plus1 = (LONG)KeGetCurrentProcessorNumberEx(NULL) + 1;
    if (ReadNoFence(&device->NicRxCpuPlus1) != plus1) {
        WriteNoFence(&device->NicRxCpuPlus1, plus1);
    }
}

// The address a datagram was sent to, from its IP_PKTINFO or IPV6_PKTINFO; AF_UNSPEC if neither.
static
VOID
OvpnSocketLocalFromControl(_In_ const WSK_DATAGRAM_INDICATION* di, _Out_ OVPN_LOCAL_ADDR* local)
{
    RtlZeroMemory(local, sizeof(*local));
    WSAMSG msg = {};
    msg.Control.buf = (CHAR*)di->ControlInfo;
    msg.Control.len = (di->ControlInfo != NULL) ? di->ControlInfoLength : 0;
    for (PCMSGHDR c = WSA_CMSG_FIRSTHDR(&msg); c != NULL; c = WSA_CMSG_NXTHDR(&msg, c)) {
        if ((c->cmsg_level == IPPROTO_IP) && (c->cmsg_type == IP_PKTINFO)) {
            const IN_PKTINFO* pi = (const IN_PKTINFO*)WSA_CMSG_DATA(c);
            local->Family = AF_INET;
            local->IPv4 = pi->ipi_addr;
            local->IfIndex = pi->ipi_ifindex;
            return;
        }
        if ((c->cmsg_level == IPPROTO_IPV6) && (c->cmsg_type == IPV6_PKTINFO)) {
            const IN6_PKTINFO* pi = (const IN6_PKTINFO*)WSA_CMSG_DATA(c);
            local->Family = AF_INET6;
            local->IPv6 = pi->ipi6_addr;
            local->IfIndex = pi->ipi6_ifindex;
            return;
        }
    }
}

_Must_inspect_result_
static
NTSTATUS
OvpnSocketUdpReceiveFromEvent(_In_ PVOID socketContext, ULONG flags, _In_opt_ PWSK_DATAGRAM_INDICATION dataIndication)
{
    OvpnSocket* sock = (OvpnSocket*)socketContext;
    POVPN_DEVICE device = sock->Device;

    if (sock->Socket == NULL) {
        LOG_ERROR("TransportSocket is not initialized");
        return STATUS_SUCCESS;
    }

    // the session this belonged to is gone; its packets are not the next one's
    if (ReadNoFence(&sock->Retired)) {
        return STATUS_SUCCESS;
    }

    OvpnSocketNoteNicCpu(device);

    while (dataIndication != NULL) {
        PMDL mdl = dataIndication->Buffer.Mdl;
        ULONG offset = dataIndication->Buffer.Offset;
        SIZE_T length = dataIndication->Buffer.Length;

        if (mdl == NULL) {
            LOG_ERROR("WSK_DATAGRAM_INDICATION has NULL MDL");
            dataIndication = dataIndication->Next;
            continue;
        }

        if (length > OVPN_SOCKET_RX_PACKET_BUFFER_SIZE) {
            LOG_ERROR("UDP datagram of size <size> is larger than buffer size <buf>",
                TraceLoggingValue(length, "size"),
                TraceLoggingValue(OVPN_SOCKET_RX_PACKET_BUFFER_SIZE, "buf"));
            return STATUS_SUCCESS;
        }

        PUCHAR buf = NULL;
        OVPN_RX_BUFFER* scratch = NULL;

        if (mdl->Next == NULL) {
            // Fast path: datagram is fully contained in a single MDL
            buf = (PUCHAR)MmGetSystemAddressForMdlSafe(mdl, LowPagePriority | MdlMappingNoExecute);
            if (buf == NULL) {
                LOG_ERROR("MmGetSystemAddressForMdlSafe failed (non-fragmented)");
                return STATUS_SUCCESS;
            }
            buf += offset;
        }
        else {
            // Slow path: reassemble a datagram scattered across MDLs. The scratch comes
            // from the pool, not from the socket: this callback runs on several
            // processors at once and one buffer between them is a race.
            if (!NT_SUCCESS(OvpnRxBufferPoolGet(device->RxBufferPool, &scratch))) {
                LOG_ERROR("RxBufferPool exhausted, dropping fragmented datagram");
                dataIndication = dataIndication->Next;
                continue;
            }
            PUCHAR const packetBuf = scratch->Head;

            SIZE_T bytesRemained = length;
            SIZE_T bytesCopied = 0;
            PMDL currentMdl = mdl;
            ULONG currentOffset = offset;

            while (currentMdl && bytesRemained > 0) {
                PUCHAR mapped = (PUCHAR)MmGetSystemAddressForMdlSafe(currentMdl, LowPagePriority | MdlMappingNoExecute);
                if (mapped == NULL) {
                    LOG_ERROR("MmGetSystemAddressForMdlSafe failed (fragmented)");
                    OvpnRxBufferPoolPut(scratch);
                    return STATUS_SUCCESS;
                }

                mapped += currentOffset;
                SIZE_T copyLength = min(bytesRemained, MmGetMdlByteCount(currentMdl) - currentOffset);
                RtlCopyMemory(packetBuf + bytesCopied, mapped, copyLength);

                bytesCopied += copyLength;
                bytesRemained -= copyLength;

                currentOffset = 0;
                currentMdl = currentMdl->Next;
            }

            buf = packetBuf;
        }

        OVPN_LOCAL_ADDR local;
        if (sock->MultiSocket) {
            OvpnSocketLocalFromControl(dataIndication, &local);
        }
        OvpnSocketProcessIncomingPacket(sock, buf, length,
            flags & WSK_FLAG_AT_DISPATCH_LEVEL,
            dataIndication->RemoteAddress, sock->MultiSocket ? &local : NULL);

        if (scratch != NULL) {
            OvpnRxBufferPoolPut(scratch);
        }

        dataIndication = dataIndication->Next;
    }

    return STATUS_SUCCESS;
}

_Must_inspect_result_
NTSTATUS
OvpnSocketTcpReceiveEvent(_In_opt_ PVOID socketContext, _In_ ULONG flags, _In_opt_ PWSK_DATA_INDICATION dataIndication, _In_ SIZE_T bytesIndicated, _Inout_ SIZE_T* bytesAccepted)
{
    UNREFERENCED_PARAMETER(bytesAccepted);
    UNREFERENCED_PARAMETER(bytesIndicated);

    if (socketContext == NULL) {
        return STATUS_SUCCESS;
    }

    OvpnSocket* sock = (OvpnSocket*)socketContext;
    POVPN_DEVICE device = sock->Device;

    // the session this belonged to is gone; its packets are not the next one's
    if (ReadNoFence(&sock->Retired)) {
        return STATUS_SUCCESS;
    }

    OvpnSocketTcpState* tcpState = &sock->TcpState;

    OvpnSocketNoteNicCpu(device);

    // iterate over data indications
    while (dataIndication != NULL) {
        PMDL mdl = dataIndication->Buffer.Mdl;
        ULONG offset = dataIndication->Buffer.Offset;
        SIZE_T dataIndicationLen = dataIndication->Buffer.Length;

        // iterate over MDLs
        while (dataIndicationLen > 0 && mdl != NULL) {
            SIZE_T mdlDataLen = min(dataIndicationLen, MmGetMdlByteCount(mdl) - offset);
            PUCHAR sysAddr = (PUCHAR)MmGetSystemAddressForMdlSafe(mdl, LowPagePriority | MdlMappingNoExecute);

            if (sysAddr == NULL) {
                RtlZeroMemory(tcpState, sizeof(OvpnSocketTcpState));
                return STATUS_SUCCESS;
            }
            sysAddr += offset;

            // there could be multiple packets inside MDL
            while (mdlDataLen > 0) {
                // have we already read packet length?
                if (tcpState->PacketLength == 0) {
                    // read packet length (or part of it)
                    USHORT packetLengthRead = (USHORT)min(mdlDataLen, sizeof(tcpState->LenBuf) - tcpState->BytesRead);
                    RtlCopyMemory(tcpState->LenBuf + tcpState->BytesRead, sysAddr, packetLengthRead);
                    tcpState->BytesRead += packetLengthRead;

                    // header fully read?
                    if (tcpState->BytesRead == sizeof(tcpState->LenBuf)) {
                        USHORT len = RtlUshortByteSwap(*(USHORT*)tcpState->LenBuf);
                        if ((len == 0) || (len > OVPN_SOCKET_RX_PACKET_BUFFER_SIZE)) {
                            LOG_ERROR("TCP <payload size> is 0 or larger than <buffer size>", TraceLoggingValue(len, "payload size"),
                                TraceLoggingValue(OVPN_SOCKET_RX_PACKET_BUFFER_SIZE, "buffer size"));
                            RtlZeroMemory(tcpState, sizeof(OvpnSocketTcpState));
                            return STATUS_SUCCESS;
                        }

                        tcpState->PacketLength = len;
                        tcpState->BytesRead = 0;
                    }

                    sysAddr += packetLengthRead;

                    mdlDataLen -= packetLengthRead;
                    dataIndicationLen -= packetLengthRead;
                }
                else {
                    // read packet content

                    SIZE_T bytesRemained = tcpState->PacketLength - tcpState->BytesRead;
                    BOOLEAN packetFitsIntoMDL = bytesRemained <= mdlDataLen;

                    if (packetFitsIntoMDL) {
                        PUCHAR buf;
                        if (tcpState->BytesRead == 0) {
                            // we haven't started reading packet and it fits into MDL, so process it in-place
                            buf = sysAddr;
                        }
                        else {
                            // copy rest of packet into buffer
                            RtlCopyMemory(tcpState->PacketBuf + tcpState->BytesRead, sysAddr, bytesRemained);
                            buf = tcpState->PacketBuf;
                        }

                        OvpnSocketProcessIncomingPacket(sock, buf, tcpState->PacketLength, flags & WSK_FLAG_AT_DISPATCH_LEVEL, NULL, NULL);

                        mdlDataLen -= bytesRemained;
                        dataIndicationLen -= bytesRemained;
                        sysAddr += bytesRemained;

                        // get ready for next packet
                        tcpState->PacketLength = 0;
                        tcpState->BytesRead = 0;
                    }
                    else {
                        // payload doesn't fit into MDL, copy rest of MDL into buffer
                        RtlCopyMemory(tcpState->PacketBuf + tcpState->BytesRead, sysAddr, mdlDataLen);

                        tcpState->BytesRead += (USHORT)mdlDataLen;

                        dataIndicationLen -= mdlDataLen;
                        mdlDataLen = 0;
                    }
                }
            }

            offset = 0;
            mdl = mdl->Next;
        }

        dataIndication = dataIndication->Next;
    }

    return STATUS_SUCCESS;
}

_Must_inspect_result_
NTSTATUS
OvpnSocketTcpDisconnectEvent(_In_opt_ PVOID socketContext, _In_ ULONG flags)
{
    UNREFERENCED_PARAMETER(flags);

    LOG_INFO("TCP disconnect");

    if (socketContext == NULL) {
        return STATUS_SUCCESS;
    }

    OvpnSocket* sock = (OvpnSocket*)socketContext;
    POVPN_DEVICE device = sock->Device;

    // the session this belonged to is gone; its disconnect is not the next one's
    if (ReadNoFence(&sock->Retired)) {
        return STATUS_SUCCESS;
    }

    // inform userspace about error
    WDFREQUEST request;
    NTSTATUS status = WdfIoQueueRetrieveNextRequest(device->PendingReadsQueue, &request);
    if (NT_SUCCESS(status)) {
        ULONG_PTR bytesCopied = 0;
        WdfRequestCompleteWithInformation(request, STATUS_CONNECTION_ABORTED, bytesCopied);
    }
    else {
        LOG_WARN("No pending read request, cannot inform userspace");
    }

    return STATUS_SUCCESS;
}

const WSK_CLIENT_DATAGRAM_DISPATCH OvpnSocketUdpDispatch = { OvpnSocketUdpReceiveFromEvent };
const WSK_CLIENT_CONNECTION_DISPATCH OvpnSocketTcpDispatch = { OvpnSocketTcpReceiveEvent, OvpnSocketTcpDisconnectEvent, NULL };

_Must_inspect_result_
_IRQL_requires_(PASSIVE_LEVEL)
static
NTSTATUS
OvpnSocketInit(WSK_PROVIDER_NPI* wskProviderNpi, WSK_REGISTRATION* wskRegistration, ADDRESS_FAMILY addressFamily, BOOLEAN tcp, PSOCKADDR localAddr,
    PSOCKADDR remoteAddr, SIZE_T remoteAddrSize, OvpnSocket* sock, PWSK_SOCKET* socket, BOOLEAN ipv6only)
{
    NTSTATUS status;
    WSK_EVENT_CALLBACK_CONTROL eventCallbackControl = {};

    // init WSK
    if (wskProviderNpi->Client == NULL) {
        LOG_INFO("Init WSK");
        GOTO_IF_NOT_NT_SUCCESS(done, status, WskCaptureProviderNPI(wskRegistration, WSK_INFINITE_WAIT, wskProviderNpi));
    }

    // create socket

    USHORT socketType = tcp ? SOCK_STREAM : SOCK_DGRAM;
    ULONG proto = tcp ? IPPROTO_TCP : IPPROTO_UDP;
    ULONG flags = tcp ? WSK_FLAG_CONNECTION_SOCKET : WSK_FLAG_DATAGRAM_SOCKET;
    PVOID dispatch = tcp ? (PVOID)&OvpnSocketTcpDispatch : (PVOID)&OvpnSocketUdpDispatch;

    GOTO_IF_NOT_NT_SUCCESS(done, status, OvpnSocketSyncOp("CreateSocket", [&status, wskProviderNpi, addressFamily, socketType, proto, flags, sock, dispatch](PIRP irp) {
        return wskProviderNpi->Dispatch->WskSocket(wskProviderNpi->Client, addressFamily, socketType, proto, flags, sock,
            dispatch, NULL, NULL, NULL, irp);
        }, [socket](PIRP irp) {
            *socket = (PWSK_SOCKET)irp->IoStatus.Information;
        }
    ));

    PWSK_PROVIDER_CONNECTION_DISPATCH connectionDispatch = (PWSK_PROVIDER_CONNECTION_DISPATCH)(*socket)->Dispatch;

    if (tcp) {
        // bind
        GOTO_IF_NOT_NT_SUCCESS(error, status, OvpnSocketSyncOp("BindSocket", [connectionDispatch, socket, localAddr](PIRP irp) {
            return connectionDispatch->WskBind(*socket, localAddr, 0, irp);
        }, [](PIRP) {}));
    }
    else {
        PWSK_PROVIDER_BASIC_DISPATCH basicDispatch = (PWSK_PROVIDER_BASIC_DISPATCH)(*socket)->Dispatch;

        if (!ipv6only) {
            LOG_INFO("Enable dual-stack");
            // enable dual-stack
            LOG_IF_NOT_NT_SUCCESS(status = OvpnSocketSyncOp("IPV6_V6ONLY", [basicDispatch, socket](PIRP irp) {
                ULONG ipv6Only = 0;
                return basicDispatch->WskControlSocket(*socket, WskSetOption, IPV6_V6ONLY, IPPROTO_IPV6, sizeof(ipv6Only), &ipv6Only, 0, NULL, NULL, irp);
                }, [](PIRP) {}));
        }

        // a multi-socket server answers from the address each peer sent to
        if (sock->MultiSocket && ((addressFamily == AF_INET) || !ipv6only)) {
            GOTO_IF_NOT_NT_SUCCESS(error, status, OvpnSocketSyncOp("IP_PKTINFO", [basicDispatch, socket](PIRP irp) {
                ULONG on = 1;
                return basicDispatch->WskControlSocket(*socket, WskSetOption, IP_PKTINFO, IPPROTO_IP, sizeof(on), &on, 0, NULL, NULL, irp);
                }, [](PIRP) {}));
        }
        if (sock->MultiSocket && (addressFamily == AF_INET6)) {
            GOTO_IF_NOT_NT_SUCCESS(error, status, OvpnSocketSyncOp("IPV6_PKTINFO", [basicDispatch, socket](PIRP irp) {
                ULONG on = 1;
                return basicDispatch->WskControlSocket(*socket, WskSetOption, IPV6_PKTINFO, IPPROTO_IPV6, sizeof(on), &on, 0, NULL, NULL, irp);
                }, [](PIRP) {}));
        }

        // bind
        PWSK_PROVIDER_DATAGRAM_DISPATCH datagramDispatch = (PWSK_PROVIDER_DATAGRAM_DISPATCH)(*socket)->Dispatch;

        GOTO_IF_NOT_NT_SUCCESS(error, status, OvpnSocketSyncOp("BindSocket", [datagramDispatch, socket, localAddr](PIRP irp) {
            return datagramDispatch->WskBind(*socket, localAddr, 0, irp);
        }, [](PIRP) {}));

        // get the locally bound address for the socket
        GOTO_IF_NOT_NT_SUCCESS(error, status, OvpnSocketSyncOp("GetLocalAddr", [datagramDispatch, socket, localAddr](PIRP irp) {
            return datagramDispatch->WskGetLocalAddress(*socket, localAddr, irp);
        }, [](PIRP) {}));

        if (remoteAddr != NULL) {
            // set remote
            GOTO_IF_NOT_NT_SUCCESS(error, status, OvpnSocketSyncOp("SetRemote", [basicDispatch, socket, remoteAddrSize, remoteAddr](PIRP irp) {
                return basicDispatch->WskControlSocket(*socket, WskIoctl, SIO_WSK_SET_REMOTE_ADDRESS, 0, remoteAddrSize, remoteAddr, 0, NULL, NULL, irp);
                }, [](PIRP) {}));
        }

        // enable ReceiveFrom event
        eventCallbackControl.NpiId = &NPI_WSK_INTERFACE_ID;
        eventCallbackControl.EventMask = WSK_EVENT_RECEIVE_FROM;

        GOTO_IF_NOT_NT_SUCCESS(error, status, connectionDispatch->Basic.WskControlSocket(*socket, WskSetOption, SO_WSK_EVENT_CALLBACK, SOL_SOCKET,
            sizeof(WSK_EVENT_CALLBACK_CONTROL), &eventCallbackControl, 0, NULL, NULL, NULL));
    }

    goto done;

error:
    // ignore return value of CloseSocket
#pragma warning(suppress: 6031)
    OvpnSocketClose(*socket);
    *socket = NULL;

done:
    return status;
}

_Must_inspect_result_
_IRQL_requires_(PASSIVE_LEVEL)
static
NTSTATUS
OvpnSocketClose(PWSK_SOCKET socket)
{
    if (socket == NULL) {
        return STATUS_SUCCESS;
    }

    NTSTATUS status;
    PWSK_PROVIDER_BASIC_DISPATCH dispatch = (PWSK_PROVIDER_BASIC_DISPATCH)socket->Dispatch;

    status = OvpnSocketSyncOp("CloseSocket", [dispatch, socket](PIRP irp) {
        return dispatch->WskCloseSocket(socket, irp);
    }, [](PIRP) { });

    return status;
}

_Function_class_(IO_COMPLETION_ROUTINE)
NTSTATUS
OvpnSocketTcpConnectComplete(_In_ PDEVICE_OBJECT deviceObj, _In_ PIRP irp, _In_ PVOID context)
{
    UNREFERENCED_PARAMETER(deviceObj);

    OvpnSocket* sock = (OvpnSocket*)context;
    POVPN_DEVICE device = sock->Device;

    // finish pending IO request
    NTSTATUS status = irp->IoStatus.Status;
    LOG_INFO("TCP Connect completed", TraceLoggingNTStatus(status, "status"));

    // Before the request, and whether or not there still is one: a connect nobody is
    // waiting on still has to be armed, or the session goes on over a deaf socket.
    // Nothing checks whether the session is still this socket's - a retired one drops
    // what it receives, so arming it costs a call and changes nothing.
    if (status == STATUS_SUCCESS) {
        WSK_EVENT_CALLBACK_CONTROL eventCallbackControl = {};
        // enable Receive and Disconnect events
        eventCallbackControl.NpiId = &NPI_WSK_INTERFACE_ID;
        eventCallbackControl.EventMask = WSK_EVENT_RECEIVE | WSK_EVENT_DISCONNECT;

        PWSK_PROVIDER_CONNECTION_DISPATCH connectionDispatch = (PWSK_PROVIDER_CONNECTION_DISPATCH)(sock->Socket)->Dispatch;
        LOG_IF_NOT_NT_SUCCESS(status = connectionDispatch->Basic.WskControlSocket(sock->Socket, WskSetOption, SO_WSK_EVENT_CALLBACK, SOL_SOCKET,
            sizeof(WSK_EVENT_CALLBACK_CONTROL), &eventCallbackControl, 0, NULL, NULL, NULL));
    }

    // The queue holds one session's request at a time, so this is only ours while the
    // session still is. A retired socket's own request went with the session it left.
    WDFREQUEST request;
    if (ReadNoFence(&sock->Retired)) {
        LOG_INFO("Connect completed after its session went, leaving the queue alone");
    }
    else if (NT_SUCCESS(WdfIoQueueRetrieveNextRequest(device->PendingNewPeerQueue, &request))) {
        WdfRequestCompleteWithInformation(request, status, 0);
    }
    else {
        LOG_WARN("No pending NewPeer requests");
    }

    // The IRP is not freed here: it belongs to the socket, so that a removal can
    // cancel it without racing this. Letting go of the socket is what frees it.
    OvpnSocketRelease(sock);

    // Always return STATUS_MORE_PROCESSING_REQUIRED to
    // terminate the completion processing of the IRP.
    return STATUS_MORE_PROCESSING_REQUIRED;
}

NTSTATUS
_Use_decl_annotations_
OvpnSocketTcpConnect(OvpnSocket* sock, PSOCKADDR remote, WDFREQUEST request)
{
    // Get pointer to the socket's provider dispatch structure
    PWSK_PROVIDER_CONNECTION_DISPATCH dispatch = (PWSK_PROVIDER_CONNECTION_DISPATCH)(sock->Socket->Dispatch);

    // Allocate an IRP
    PIRP irp = IoAllocateIrp(1, FALSE);

    // Check result
    if (!irp)
    {
        // Return error
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    // Set the completion routine for the IRP
    IoSetCompletionRoutine(irp, OvpnSocketTcpConnectComplete, sock, TRUE, TRUE, TRUE);

    // Our own copy: the caller's address points into the request, which can be
    // completed and its buffer freed while the connect is still in flight.
    RtlCopyMemory(&sock->Remote, remote,
        remote->sa_family == AF_INET ? sizeof(SOCKADDR_IN) : sizeof(SOCKADDR_IN6));

    // The connect holds the socket open while it is in flight, so a session torn down
    // underneath it cannot close the socket it is connecting on.
    OvpnSocketReference(sock);

    // The socket owns it from here, and frees it when it closes.
    sock->ConnectIrp = irp;

    // Park the request before starting the connect: from here the completion owns it,
    // which is why this returns STATUS_PENDING whatever the connect makes of it.
    NTSTATUS status;
    LOG_IF_NOT_NT_SUCCESS(status = WdfRequestForwardToIoQueue(request, sock->Device->PendingNewPeerQueue));
    if (!NT_SUCCESS(status)) {
        OvpnSocketRelease(sock);
        return status;
    }

    LOG_INFO("TCP Connect initiated");

    // Initiate the connect operation on the socket
    LOG_IF_NOT_NT_SUCCESS(dispatch->WskConnect(sock->Socket, (PSOCKADDR)&sock->Remote, 0, irp));

    return STATUS_PENDING;
}

static
VOID
OvpnSocketFinalizeTxBuffer(_In_ OVPN_TX_BUFFER* buffer, NTSTATUS ioStatus, ULONG bytesSent)
{
    // only a parked TCP write has a request still waiting on the outcome
    if (buffer->IoQueue != WDF_NO_HANDLE) {
        WDFREQUEST request;
        if (NT_SUCCESS(WdfIoQueueRetrieveNextRequest(buffer->IoQueue, &request))) {
            WdfRequestCompleteWithInformation(request, ioStatus, bytesSent);
        }
    }

    while (buffer != NULL) {
        OVPN_TX_BUFFER* next = (OVPN_TX_BUFFER*)buffer->WskBufList.Next;
        OVPN_DEVICE* dev = (OVPN_DEVICE*)OvpnTxBufferPoolGetContext(buffer->Pool);
        if (buffer->ControlChannel) {
            if ((InterlockedDecrement(&dev->TxControlInFlight) < (OVPN_TX_CONTROL_INFLIGHT_MAX / 2)) &&
                (InterlockedExchange(&dev->TxControlWaiting, 0) == 1)) {
                LOG_INFO("Control writes have caught up with their sends");
            }
        }
        OvpnTxBufferPoolPut(buffer);
        buffer = next;
    }
}

_Function_class_(IO_COMPLETION_ROUTINE)
NTSTATUS
OvpnSocketSendComplete(_In_ PDEVICE_OBJECT deviceObj, _In_ PIRP irp, _In_ PVOID ctx)
{
    UNREFERENCED_PARAMETER(deviceObj);

    OVPN_TX_BUFFER* buffer = (OVPN_TX_BUFFER*)ctx;
    OVPN_DEVICE* device = (OVPN_DEVICE*)OvpnTxBufferPoolGetContext(buffer->Pool);
    ULONG bytesSend = (ULONG)(irp->IoStatus.Information);

    if (irp->IoStatus.Status != STATUS_SUCCESS) {
        LOG_ERROR("Send failed", TraceLoggingNTStatus(irp->IoStatus.Status, "status"));
        InterlockedIncrementNoFence(buffer->ControlChannel ? &device->Stats.LostOutControlPackets : &device->Stats.LostOutDataPackets);

        // the address may be gone, like Linux's reset_local
        if (buffer->SendPeerId >= 0) {
            OvpnPeerResetLocal(device, buffer->SendPeerId, &buffer->SendFrom);
        }
    }
    else if (!buffer->ControlChannel) {
        InterlockedExchangeAddNoFence64(&device->Stats.TransportBytesSent, bytesSend);
    }

    if (buffer->Tcp) {
        bytesSend -= 2; // the length prefix the driver added is not the caller's
    }
    OvpnSocketFinalizeTxBuffer(buffer, irp->IoStatus.Status, bytesSend);

    IoFreeIrp(irp);

    return STATUS_MORE_PROCESSING_REQUIRED;
}

// a control packet queued for a read that one socket received
static
BOOLEAN
OvpnSocketControlPacketIsFrom(PLIST_ENTRY entry, PVOID ctx)
{
    OVPN_RX_BUFFER* buffer = CONTAINING_RECORD(entry, OVPN_RX_BUFFER, QueueListEntry);
    return (buffer->Len >= sizeof(OVPN_MP_CONTROL_HDR_V3)) &&
        (((POVPN_MP_CONTROL_HDR_V3)buffer->Data)->SocketId == *(UCHAR*)ctx);
}

// Frees a stopped socket's id once it is closed, dropping the control packets it left
// queued: nothing read after this carries the id until a new socket gets it.
static
VOID
OvpnSocketFreeId(_In_ OVPN_DEVICE* device, _In_ OvpnSocket* sock)
{
    UCHAR id = sock->Id;
    LIST_ENTRY dropped;
    InitializeListHead(&dropped);

    KIRQL kirql = ExAcquireSpinLockExclusive(&device->SpinLock);
    BOOLEAN const current = (sock->Session == device->SocketSession);
    if (current) {
        OvpnBufferQueueExtract(device->ControlRxBufferQueue, OvpnSocketControlPacketIsFrom, &id, &dropped);
        device->SocketIdsInUse &= ~(1UL << id);
    }
    ExReleaseSpinLockExclusive(&device->SpinLock, kirql);

    ULONG count = 0;
    while (!IsListEmpty(&dropped)) {
        OvpnRxBufferPoolPut(CONTAINING_RECORD(RemoveHeadList(&dropped), OVPN_RX_BUFFER, QueueListEntry));
        count++;
    }

    LOG_INFO("Socket id freed", TraceLoggingValue(id, "id"), TraceLoggingValue(current, "current"),
        TraceLoggingValue(count, "droppedControlPackets"));

    KeSetEvent(&device->SocketClosedEvent, IO_NO_INCREMENT, FALSE);
}

_IRQL_requires_(PASSIVE_LEVEL)
static
VOID
OvpnSocketCloseAndFree(_In_ OvpnSocket* sock)
{
    LOG_IF_NOT_NT_SUCCESS(OvpnSocketClose(sock->Socket));

    PIO_WORKITEM workItem = sock->CloseWorkItem;
    POVPN_DEVICE device = sock->Device;

    // closed, so its callbacks are done: what it queued can go, then its id
    if (sock->Stopped) {
        OvpnSocketFreeId(device, sock);
    }

    // Out of the list first: a removal cancels under the lock, so it must not be able
    // to reach this socket once its connect IRP is gone.
    KIRQL kirql = ExAcquireSpinLockExclusive(&device->SpinLock);
    RemoveEntryList(&sock->Link);
    ExReleaseSpinLockExclusive(&device->SpinLock, kirql);

    if (sock->ConnectIrp != NULL) {
        IoFreeIrp(sock->ConnectIrp);
    }

    ExFreePoolWithTag(sock, 'sovo');

    // outlives the socket it was created for, so that it can be the thing that frees it
    if (workItem != NULL) {
        IoFreeWorkItem(workItem);
    }

    // Last of all: removal resumes on this.
    ExReleaseRundownProtection(&device->SocketRundown);
}

IO_WORKITEM_ROUTINE OvpnSocketCloseWorkItem;

_Use_decl_annotations_
VOID
OvpnSocketCloseWorkItem(PDEVICE_OBJECT deviceObj, PVOID context)
{
    UNREFERENCED_PARAMETER(deviceObj);

    OvpnSocketCloseAndFree((OvpnSocket*)context);
}

_Use_decl_annotations_
VOID
OvpnSocketReference(OvpnSocket* sock)
{
    InterlockedIncrement(&sock->Refs);
}

static
VOID
OvpnSocketReleaseInternal(_In_opt_ OvpnSocket* sock, BOOLEAN mayBlock)
{
    if (sock == NULL) {
        return;
    }

    LONG const refs = InterlockedDecrement(&sock->Refs);

    // A holder that lets go twice would close a socket others are still using, and the
    // count is the only place that shows it. Cheap: this is a teardown path, not a send.
    if (refs < 0) {
        LOG_ERROR("Socket reference count underflow", TraceLoggingValue(refs, "refs"));
        NT_ASSERT(FALSE);
        return;
    }

    if (refs != 0) {
        return;
    }

    // Nobody can reach it any more, so closing it is all that is left. Closing waits for
    // WSK, so it only happens here when the caller is somewhere that can wait.
    if (mayBlock && (KeGetCurrentIrql() == PASSIVE_LEVEL)) {
        OvpnSocketCloseAndFree(sock);
    }
    else {
        IoQueueWorkItem(sock->CloseWorkItem, OvpnSocketCloseWorkItem, DelayedWorkQueue, sock);
    }
}

_Use_decl_annotations_
VOID
OvpnSocketRelease(OvpnSocket* sock)
{
    OvpnSocketReleaseInternal(sock, TRUE);
}

_Use_decl_annotations_
VOID
OvpnSocketReleaseNoBlock(OvpnSocket* sock)
{
    OvpnSocketReleaseInternal(sock, FALSE);
}

_Use_decl_annotations_
PSOCKADDR
OvpnSocketSendAddr(const OvpnSocket* sock, PSOCKADDR sa, SOCKADDR_IN6* mapped)
{
    RtlZeroMemory(mapped, sizeof(*mapped));
    if (!sock->DualStack || (sa->sa_family != AF_INET)) {
        return sa;
    }

    const SOCKADDR_IN* v4 = (const SOCKADDR_IN*)sa;
    mapped->sin6_family = AF_INET6;
    mapped->sin6_port = v4->sin_port;
    mapped->sin6_addr.u.Byte[10] = 0xff;
    mapped->sin6_addr.u.Byte[11] = 0xff;
    RtlCopyMemory(&mapped->sin6_addr.u.Byte[12], &v4->sin_addr, sizeof(IN_ADDR));
    return (PSOCKADDR)mapped;
}

_Use_decl_annotations_
OvpnSocket*
OvpnSocketGetById(OVPN_DEVICE* device, ULONG id)
{
    if (id >= OVPN_SOCKET_SLOTS) {
        return NULL;
    }

    KIRQL kirql = ExAcquireSpinLockShared(&device->SpinLock);

    OvpnSocket* sock = device->SocketSlots[id];
    if (sock != NULL) {
        OvpnSocketReference(sock);
    }

    ExReleaseSpinLockShared(&device->SpinLock, kirql);

    return sock;
}

_Use_decl_annotations_
OvpnSocket*
OvpnSocketGet(OVPN_DEVICE* device)
{
    return OvpnSocketGetById(device, 0);
}

_Use_decl_annotations_
VOID
OvpnSocketPublish(OVPN_DEVICE* device, OvpnSocket* sock)
{
    // the slot's own reference, taken before it can be found there
    if (sock != NULL) {
        OvpnSocketReference(sock);
    }

    KIRQL kirql = ExAcquireSpinLockExclusive(&device->SpinLock);
    OvpnSocket* previous = device->SocketSlots[0];
    device->SocketSlots[0] = sock;

    // Set here for tidiness, not for ordering: the receive callbacks do not take this
    // lock, so a reader that already passed the check carries on regardless. What
    // stops it reaching the next session is the close, which the release below does
    // once the last holder lets go.
    if (previous != NULL) {
        WriteNoFence(&previous->Retired, 1);
    }

    ExReleaseSpinLockExclusive(&device->SpinLock, kirql);

    // whoever is still sending over it keeps it alive until they are done
    OvpnSocketRelease(previous);
}

_Use_decl_annotations_
VOID
OvpnSocketRetireAll(OVPN_DEVICE* device)
{
    OvpnSocket* previous[OVPN_SOCKET_SLOTS];

    // retired for tidiness, as in OvpnSocketPublish
    KIRQL kirql = ExAcquireSpinLockExclusive(&device->SpinLock);
    for (ULONG i = 0; i < OVPN_SOCKET_SLOTS; i++) {
        previous[i] = device->SocketSlots[i];
        device->SocketSlots[i] = NULL;
        if (previous[i] != NULL) {
            WriteNoFence(&previous[i]->Retired, 1);
        }
    }
    device->SocketIdsInUse = 0;
    device->NextSocketId = 0;
    device->SocketSession++;
    device->MultiSocket = FALSE;
    ExReleaseSpinLockExclusive(&device->SpinLock, kirql);

    // whoever is still sending over them keeps them alive until they are done
    for (ULONG i = 0; i < OVPN_SOCKET_SLOTS; i++) {
        OvpnSocketRelease(previous[i]);
    }
}

_Use_decl_annotations_
BOOLEAN
OvpnSocketIsMultiSocket(OVPN_DEVICE* device)
{
    KIRQL kirql = ExAcquireSpinLockShared(&device->SpinLock);
    BOOLEAN const multi = device->MultiSocket;
    ExReleaseSpinLockShared(&device->SpinLock, kirql);

    return multi;
}

_Use_decl_annotations_
BOOLEAN
OvpnSocketAny(OVPN_DEVICE* device)
{
    for (ULONG i = 0; i < OVPN_SOCKET_SLOTS; i++) {
        if (ReadPointerNoFence((PVOID volatile*)&device->SocketSlots[i]) != NULL) {
            return TRUE;
        }
    }

    return FALSE;
}

_Use_decl_annotations_
NTSTATUS
OvpnSocketReserveId(OVPN_DEVICE* device, UCHAR* id, ULONG* session)
{
    C_ASSERT(OVPN_SOCKET_SLOTS <= 32);

    NTSTATUS status = STATUS_TOO_MANY_ADDRESSES;

    KIRQL kirql = ExAcquireSpinLockExclusive(&device->SpinLock);
    if (!device->MultiSocket && (device->SocketSlots[0] != NULL)) {
        status = STATUS_INVALID_DEVICE_STATE;
    }
    else {
        for (ULONG i = 0; i < OVPN_SOCKET_SLOTS; i++) {
            UCHAR const candidate = (UCHAR)((device->NextSocketId + i) % OVPN_SOCKET_SLOTS);
            if ((device->SocketIdsInUse & (1UL << candidate)) == 0) {
                device->SocketIdsInUse |= 1UL << candidate;
                device->NextSocketId = (UCHAR)((candidate + 1) % OVPN_SOCKET_SLOTS);
                device->MultiSocket = TRUE;
                *id = candidate;
                *session = device->SocketSession;
                status = STATUS_SUCCESS;
                break;
            }
        }
    }
    ExReleaseSpinLockExclusive(&device->SpinLock, kirql);

    return status;
}

_Use_decl_annotations_
VOID
OvpnSocketUnreserveId(OVPN_DEVICE* device, UCHAR id, ULONG session)
{
    KIRQL kirql = ExAcquireSpinLockExclusive(&device->SpinLock);
    if (session == device->SocketSession) {
        device->SocketIdsInUse &= ~(1UL << id);
    }
    ExReleaseSpinLockExclusive(&device->SpinLock, kirql);
}

_Use_decl_annotations_
NTSTATUS
OvpnSocketStop(OVPN_DEVICE* device, ULONG id)
{
    NTSTATUS status = STATUS_SUCCESS;
    OvpnSocket* sock = NULL;

    KIRQL kirql = ExAcquireSpinLockExclusive(&device->SpinLock);
    if (!device->MultiSocket) {
        status = STATUS_INVALID_DEVICE_STATE;
    }
    else if ((id >= OVPN_SOCKET_SLOTS) || (device->SocketSlots[id] == NULL)) {
        status = STATUS_INVALID_PARAMETER;
    }
    else {
        sock = device->SocketSlots[id];

        // its peers send over it, so they go first
        PVOID restartKey = NULL;
        OvpnPeerContext** ptr;
        while ((ptr = (OvpnPeerContext**)RtlEnumerateGenericTableWithoutSplaying(&device->Peers, &restartKey)) != NULL) {
            if ((*ptr)->Socket == sock) {
                status = STATUS_DEVICE_BUSY;
                break;
            }
        }

        if (NT_SUCCESS(status)) {
            device->SocketSlots[id] = NULL;
            WriteNoFence(&sock->Retired, 1);
            sock->Stopped = TRUE;
            KeClearEvent(&device->SocketClosedEvent);
        }
        else {
            sock = NULL;
        }
    }
    ExReleaseSpinLockExclusive(&device->SpinLock, kirql);

    if (sock == NULL) {
        LOG_ERROR("Socket not stopped", TraceLoggingValue(id, "id"), TraceLoggingNTStatus(status, "status"));
        return status;
    }

    LOG_INFO("Socket stopped", TraceLoggingValue(id, "id"));

    // the slot's reference: usually the last, unless a send is still on its way
    OvpnSocketRelease(sock);

    // a send that never completes only costs the caller its port for a while
    LARGE_INTEGER timeout;
    timeout.QuadPart = -10LL * 1000 * 1000 * 5;
    if (KeWaitForSingleObject(&device->SocketClosedEvent, Executive, KernelMode, FALSE, &timeout) == STATUS_TIMEOUT) {
        LOG_WARN("Stopped socket still closing", TraceLoggingValue(id, "id"));
    }

    return STATUS_SUCCESS;
}

_Use_decl_annotations_
NTSTATUS
OvpnSocketInstall(OVPN_DEVICE* device, OvpnSocket* sock)
{
    NTSTATUS status = STATUS_SUCCESS;

    OvpnSocketReference(sock);

    // the session may have ended since the id was reserved
    KIRQL kirql = ExAcquireSpinLockExclusive(&device->SpinLock);
    if (device->MultiSocket && (sock->Session == device->SocketSession) &&
        (device->SocketIdsInUse & (1UL << sock->Id)) && (device->SocketSlots[sock->Id] == NULL)) {
        device->SocketSlots[sock->Id] = sock;
    }
    else {
        status = STATUS_CANCELLED;
    }
    ExReleaseSpinLockExclusive(&device->SpinLock, kirql);

    if (!NT_SUCCESS(status)) {
        OvpnSocketRelease(sock);
    }

    return status;
}

_Use_decl_annotations_
NTSTATUS
OvpnSocketCreate(OVPN_DEVICE* device, UCHAR id, ADDRESS_FAMILY addrFamily, BOOLEAN tcp, PSOCKADDR localAddr,
    PSOCKADDR remoteAddr, SIZE_T remoteAddrSize, BOOLEAN ipv6only, OvpnSocket** sock)
{
    *sock = NULL;

    OvpnSocket* newSock = (OvpnSocket*)ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(OvpnSocket), 'sovo');
    if (newSock == NULL) {
        LOG_ERROR("Failed to allocate socket");
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    newSock->Device = device;
    newSock->Id = id;
    newSock->MultiSocket = OvpnSocketIsMultiSocket(device);
    newSock->Tcp = tcp;
    newSock->DualStack = (addrFamily == AF_INET6) && !tcp && !ipv6only;
    newSock->Refs = 1;

    // Created up front, because the path that needs it is the one that cannot fail. It
    // hangs off the WDM device object, which holds its own reference, rather than off
    // the WDFDEVICE whose cleanup is what ends up waiting for it.
    NTSTATUS status;
    newSock->CloseWorkItem = IoAllocateWorkItem(WdfDeviceWdmGetDeviceObject(device->WdfDevice));
    if (newSock->CloseWorkItem == NULL) {
        LOG_ERROR("Failed to allocate the socket close work item");
        status = STATUS_INSUFFICIENT_RESOURCES;
        goto error;
    }

    // Taken before the WSK socket exists and released only once it is closed. Failing
    // means the device is going away, and there is no point creating anything.
    if (!ExAcquireRundownProtection(&device->SocketRundown)) {
        LOG_ERROR("Device is going away, not creating a socket");
        status = STATUS_DEVICE_REMOVED;
        goto error;
    }

    POVPN_DRIVER driver = OvpnGetDriverContext(WdfGetDriver());
    GOTO_IF_NOT_NT_SUCCESS(rundown, status, OvpnSocketInit(&driver->WskProviderNpi, &driver->WskRegistration,
        addrFamily, tcp, localAddr, remoteAddr, remoteAddrSize, newSock, &newSock->Socket, ipv6only));

    KIRQL kirql = ExAcquireSpinLockExclusive(&device->SpinLock);
    InsertTailList(&device->Sockets, &newSock->Link);
    ExReleaseSpinLockExclusive(&device->SpinLock, kirql);

    *sock = newSock;

    return STATUS_SUCCESS;

rundown:
    if (!NT_SUCCESS(status)) {
        ExReleaseRundownProtection(&device->SocketRundown);
    }

error:
    if (newSock->CloseWorkItem != NULL) {
        IoFreeWorkItem(newSock->CloseWorkItem);
    }
    ExFreePoolWithTag(newSock, 'sovo');

    return status;
}

// Data packets of one transmit pass over TCP, copied back to back behind their length prefixes so
// the stream gets one send instead of one per packet.
struct OVPN_TCP_BATCH
{
    OVPN_DEVICE* Device;
    PMDL Mdl;
    ULONG Packets;
    ULONG Len;
#pragma warning(suppress:4200) //nonstandard extension used: zero-sized array in struct/union
    UCHAR Data[];
};

IO_COMPLETION_ROUTINE OvpnSocketSendTcpBatchComplete;

_Use_decl_annotations_
NTSTATUS
OvpnSocketSendTcpBatchComplete(PDEVICE_OBJECT deviceObj, PIRP irp, PVOID ctx)
{
    UNREFERENCED_PARAMETER(deviceObj);

    OVPN_TCP_BATCH* batch = (OVPN_TCP_BATCH*)ctx;

    if (irp->IoStatus.Status != STATUS_SUCCESS) {
        LOG_ERROR("Send failed", TraceLoggingNTStatus(irp->IoStatus.Status, "status"));
        InterlockedExchangeAddNoFence(&batch->Device->Stats.LostOutDataPackets, (LONG)batch->Packets);
    }
    else {
        InterlockedExchangeAddNoFence64(&batch->Device->Stats.TransportBytesSent, irp->IoStatus.Information);
    }

    IoFreeMdl(batch->Mdl);
    ExFreePoolWithTag(batch, 'tbvo');
    IoFreeIrp(irp);

    return STATUS_MORE_PROCESSING_REQUIRED;
}

_Use_decl_annotations_
VOID
OvpnSocketSendTcpBatch(OvpnSocket* ovpnSocket, OVPN_TX_BUFFER* head)
{
    OVPN_DEVICE* device = (OVPN_DEVICE*)OvpnTxBufferPoolGetContext(head->Pool);

    ULONG len = 0;
    ULONG packets = 0;
    for (OVPN_TX_BUFFER* b = head; b != NULL; b = (OVPN_TX_BUFFER*)b->WskBufList.Next) {
        len += 2 + (ULONG)b->Len;
        ++packets;
    }

    OVPN_TCP_BATCH* batch = (OVPN_TCP_BATCH*)ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(OVPN_TCP_BATCH) + len, 'tbvo');
    PMDL mdl = (batch != NULL) ? IoAllocateMdl(batch->Data, len, FALSE, FALSE, NULL) : NULL;
    PIRP irp = (mdl != NULL) ? IoAllocateIrp(1, FALSE) : NULL;
    if ((irp == NULL) || (ovpnSocket->Socket == NULL)) {
        if (irp != NULL) {
            IoFreeIrp(irp);
        }
        if (mdl != NULL) {
            IoFreeMdl(mdl);
        }
        if (batch != NULL) {
            ExFreePoolWithTag(batch, 'tbvo');
        }
        InterlockedExchangeAddNoFence(&device->Stats.LostOutDataPackets, (LONG)packets);
        OvpnSocketFinalizeTxBuffer(head, STATUS_INSUFFICIENT_RESOURCES, 0);
        return;
    }
    MmBuildMdlForNonPagedPool(mdl);

    batch->Device = device;
    batch->Mdl = mdl;
    batch->Packets = packets;
    batch->Len = len;

    // the length prefix is the OpenVPN protocol's framing over TCP
    PUCHAR p = batch->Data;
    for (OVPN_TX_BUFFER* b = head; b != NULL; b = (OVPN_TX_BUFFER*)b->WskBufList.Next) {
        *(UINT16 UNALIGNED*)p = RtlUshortByteSwap((USHORT)b->Len);
        RtlCopyMemory(p + 2, b->Data, b->Len);
        p += 2 + b->Len;
    }

    // copied, so the buffers go back now rather than at completion
    OvpnSocketFinalizeTxBuffer(head, STATUS_SUCCESS, 0);

    IoSetCompletionRoutine(irp, OvpnSocketSendTcpBatchComplete, batch, TRUE, TRUE, TRUE);

    WSK_BUF wskBuf{ mdl, 0, len };
    PWSK_PROVIDER_CONNECTION_DISPATCH connectionDispatch = (PWSK_PROVIDER_CONNECTION_DISPATCH)ovpnSocket->Socket->Dispatch;
    LOG_IF_NOT_NT_SUCCESS(connectionDispatch->WskSend(ovpnSocket->Socket, &wskBuf, WSK_FLAG_NODELAY, irp));
}

_Use_decl_annotations_
VOID
OvpnLocalAddrFromSockaddr(const SOCKADDR* sa, OVPN_LOCAL_ADDR* local)
{
    static const IN6_ADDR any6 = {};

    RtlZeroMemory(local, sizeof(*local));
    if (sa->sa_family == AF_INET) {
        const SOCKADDR_IN* a = (const SOCKADDR_IN*)sa;
        if (a->sin_addr.s_addr != INADDR_ANY) {
            local->Family = AF_INET;
            local->IPv4 = a->sin_addr;
        }
    }
    else if (sa->sa_family == AF_INET6) {
        const SOCKADDR_IN6* a = (const SOCKADDR_IN6*)sa;
        if (!RtlEqualMemory(&a->sin6_addr, &any6, sizeof(any6))) {
            local->Family = AF_INET6;
            local->IPv6 = a->sin6_addr;
            local->IfIndex = a->sin6_scope_id;
        }
    }
}

// The control information that sends a datagram from this address, written into the buffer;
// its length, 0 for the OS's choice.
static
ULONG
OvpnSocketLocalToControl(_In_opt_ const OVPN_LOCAL_ADDR* local, _Out_writes_bytes_(OVPN_SEND_CONTROL_MAX) UCHAR* ctl)
{
    PCMSGHDR c = (PCMSGHDR)ctl;

    if ((local != NULL) && (local->Family == AF_INET)) {
        c->cmsg_len = WSA_CMSG_LEN(sizeof(IN_PKTINFO));
        c->cmsg_level = IPPROTO_IP;
        c->cmsg_type = IP_PKTINFO;
        IN_PKTINFO* pi = (IN_PKTINFO*)WSA_CMSG_DATA(c);
        pi->ipi_addr = local->IPv4;
        pi->ipi_ifindex = local->IfIndex;
        return WSA_CMSG_SPACE(sizeof(IN_PKTINFO));
    }

    if ((local != NULL) && (local->Family == AF_INET6)) {
        c->cmsg_len = WSA_CMSG_LEN(sizeof(IN6_PKTINFO));
        c->cmsg_level = IPPROTO_IPV6;
        c->cmsg_type = IPV6_PKTINFO;
        IN6_PKTINFO* pi = (IN6_PKTINFO*)WSA_CMSG_DATA(c);
        pi->ipi6_addr = local->IPv6;
        pi->ipi6_ifindex = local->IfIndex;
        return WSA_CMSG_SPACE(sizeof(IN6_PKTINFO));
    }

    return 0;
}

_Use_decl_annotations_
NTSTATUS
OvpnSocketSend(OvpnSocket* ovpnSocket, OVPN_TX_BUFFER* buffer, SOCKADDR* sa, const OVPN_LOCAL_ADDR* local, INT32 peerId) {
    OVPN_DEVICE* device = (OVPN_DEVICE*)OvpnTxBufferPoolGetContext(buffer->Pool);

    PWSK_SOCKET socket = ovpnSocket->Socket;

    PIRP irp = IoAllocateIrp(1, FALSE);
    if (irp == NULL) {
        LOG_ERROR("Failed to allocate IRP");
        InterlockedIncrementNoFence(buffer->ControlChannel ? &device->Stats.LostOutControlPackets : &device->Stats.LostOutDataPackets);
        OvpnSocketFinalizeTxBuffer(buffer, STATUS_INSUFFICIENT_RESOURCES, 0);
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    if (socket == NULL) {
        LOG_ERROR("Socket is NULL");
        IoFreeIrp(irp);
        InterlockedIncrementNoFence(buffer->ControlChannel ? &device->Stats.LostOutControlPackets : &device->Stats.LostOutDataPackets);
        OvpnSocketFinalizeTxBuffer(buffer, STATUS_INVALID_DEVICE_STATE, 0);
        return STATUS_INVALID_DEVICE_STATE;
    }

    // completion routine will be called in any case and will free IRP
    IoSetCompletionRoutine(irp, OvpnSocketSendComplete, buffer, TRUE, TRUE, TRUE);

    buffer->SendPeerId = -1;

    buffer->Tcp = ovpnSocket->Tcp;

    // prepend TCP packet with size, as required by OpenVPN protocol
    if (ovpnSocket->Tcp) {
        UINT16 len = RtlUshortByteSwap(buffer->Len);
        *(UINT16*)OvpnTxBufferPush(buffer, 2) = len;
    }

    NTSTATUS status;
    if (ovpnSocket->Tcp) {
        WSK_BUF wskBuf{ buffer->Mdl, FIELD_OFFSET(OVPN_TX_BUFFER, Head) + (ULONG)(buffer->Data - buffer->Head), buffer->Len };
        PWSK_PROVIDER_CONNECTION_DISPATCH connectionDispatch = (PWSK_PROVIDER_CONNECTION_DISPATCH)socket->Dispatch;
        LOG_IF_NOT_NT_SUCCESS(status = connectionDispatch->WskSend(socket, &wskBuf, WSK_FLAG_NODELAY, irp));
    }
    else {
        ULONG ctlLen = OvpnSocketLocalToControl(local, buffer->SendControl);
        PCMSGHDR ctl = (ctlLen != 0) ? (PCMSGHDR)buffer->SendControl : NULL;
        if (ctlLen != 0) {
            buffer->SendPeerId = peerId;
            buffer->SendFrom = *local;
        }
        PWSK_PROVIDER_DATAGRAM_DISPATCH datagramDispatch = (PWSK_PROVIDER_DATAGRAM_DISPATCH)socket->Dispatch;

        if (buffer->WskBufList.Buffer.Length != 0) {
            LOG_IF_NOT_NT_SUCCESS(status = datagramDispatch->WskSendMessages(socket, &buffer->WskBufList, 0, sa, ctlLen, ctl, irp));
        } else {
            WSK_BUF wskBuf{ buffer->Mdl, FIELD_OFFSET(OVPN_TX_BUFFER, Head) + (ULONG)(buffer->Data - buffer->Head), buffer->Len };
            LOG_IF_NOT_NT_SUCCESS(status = datagramDispatch->WskSendTo(socket, &wskBuf, 0, sa, ctlLen, ctl, irp));
        }
    }

    return status;
}
