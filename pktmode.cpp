/*
 *  ovpn-dco-win OpenVPN protocol accelerator for Windows
 *
 *  Copyright (C) 2026- OpenVPN Inc <sales@openvpn.net>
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
#include <wdf.h>
#include <netadaptercx.h>

#include "adapter.h"
#include "driver.h"
#include "pktmode.h"
#include "trace.h"

// a read must take the largest packet whole
#define OVPN_PKT_READ_MIN OVPN_PKT_RECORD_SIZE(OVPN_DCO_MTU_MAX)

// The length an IP packet's header gives, if it is one the stack can parse and it fits in
// avail; else 0. The rest of the header is the stack's to check.
static
size_t
OvpnPktIpLen(_In_reads_bytes_(avail) const UCHAR* data, size_t avail)
{
    size_t len;
    if ((avail >= 20) && ((data[0] >> 4) == 4)) {
        len = ((size_t)data[2] << 8) | data[3];
        if (len < 20) {
            return 0;
        }
    }
    else if ((avail >= 40) && ((data[0] >> 4) == 6)) {
        len = 40 + (((size_t)data[4] << 8) | data[5]);
    }
    else {
        return 0;
    }

    return ((len <= avail) && (len <= OVPN_DCO_MTU_MAX)) ? len : 0;
}

static
BOOLEAN
OvpnPktActive(_In_ OVPN_DEVICE* device)
{
    return ReadNoFence((volatile LONG*)&device->Mode) == OVPN_MODE_PKT;
}

_Use_decl_annotations_
VOID
OvpnPktStart(OVPN_DEVICE* device)
{
    // in packet mode ReceivedDataPackets counts only what Windows took of ours
    device->PktRxWritten = (ULONG)ReadNoFence(&device->Stats.ReceivedDataPackets);
}

_Use_decl_annotations_
VOID
OvpnPktStop(OVPN_DEVICE* device)
{
    // after the mode changed: a hold that takes the lock later sees it and drops
    LIST_ENTRY dropped;
    KIRQL irql = ExAcquireSpinLockExclusive(&device->PktLock);
    OvpnListMoveAll(&device->PktHeld, &dropped);
    device->PktHeldCount = 0;
    ExReleaseSpinLockExclusive(&device->PktLock, irql);

    while (!IsListEmpty(&dropped)) {
        OvpnRxBufferPoolPut(CONTAINING_RECORD(RemoveHeadList(&dropped), OVPN_RX_BUFFER, QueueListEntry));
    }

    // what was written and not yet taken; in packet mode nothing else is queued there
    while (LIST_ENTRY* entry = OvpnBufferQueueDequeue(device->DataRxBufferQueue)) {
        OvpnRxBufferPoolPut(CONTAINING_RECORD(entry, OVPN_RX_BUFFER, QueueListEntry));
    }
}

_Use_decl_annotations_
BOOLEAN
OvpnPktHold(OVPN_DEVICE* device, OVPN_RX_BUFFER* buffer)
{
    SIZE_T const len = buffer->Len;

    // userspace splits a read by the IP length, so it must be the packet's
    if (OvpnPktIpLen(buffer->Data, len) != len) {
        OvpnRxBufferPoolPut(buffer);
        return FALSE;
    }

    KIRQL irql = ExAcquireSpinLockExclusive(&device->PktLock);
    BOOLEAN const keep = OvpnPktActive(device) && (device->PktHeldCount < OVPN_PKT_QUEUE_LIMIT);
    if (keep) {
        InsertTailList(&device->PktHeld, &buffer->QueueListEntry);
        device->PktHeldCount++;
    }
    ExReleaseSpinLockExclusive(&device->PktLock, irql);

    if (keep) {
        InterlockedExchangeAddNoFence64(&device->Stats.TunBytesSent, len);
    }
    else {
        OvpnRxBufferPoolPut(buffer);
    }
    return keep;
}

_Use_decl_annotations_
VOID
OvpnPktDeliver(OVPN_DEVICE* device, BOOLEAN cancelStopped)
{
    for (;;) {
        LIST_ENTRY sent;
        InitializeListHead(&sent);
        WDFREQUEST request;
        ULONG_PTR filled = 0;
        NTSTATUS status = STATUS_CANCELLED;

        // Filled under the lock, so reads get packets in the order they were parked.
        KIRQL irql = ExAcquireSpinLockExclusive(&device->PktLock);
        BOOLEAN const active = OvpnPktActive(device);
        if ((active ? IsListEmpty(&device->PktHeld) : !cancelStopped) ||
            !NT_SUCCESS(WdfIoQueueRetrieveNextRequest(device->PendingReadsQueue, &request))) {
            ExReleaseSpinLockExclusive(&device->PktLock, irql);
            return;
        }

        if (active) {
            UCHAR* out;
            size_t outLen;
            status = WdfRequestRetrieveOutputBuffer(request, OVPN_PKT_READ_MIN, (PVOID*)&out, &outLen);
            if (NT_SUCCESS(status)) {
                while (!IsListEmpty(&device->PktHeld)) {
                    OVPN_RX_BUFFER* buffer = CONTAINING_RECORD(device->PktHeld.Flink, OVPN_RX_BUFFER, QueueListEntry);
                    size_t const record = OVPN_PKT_RECORD_SIZE(buffer->Len);
                    if (record > outLen - filled) {
                        break;
                    }

                    RtlCopyMemory(out + filled, buffer->Data, buffer->Len);
                    RtlZeroMemory(out + filled + buffer->Len, record - buffer->Len);
                    filled += record;

                    InsertTailList(&sent, RemoveHeadList(&device->PktHeld));
                    device->PktHeldCount--;
                }
            }
        }
        ExReleaseSpinLockExclusive(&device->PktLock, irql);

        // the buffers first: completing can let device removal delete the pool
        while (!IsListEmpty(&sent)) {
            OvpnRxBufferPoolPut(CONTAINING_RECORD(RemoveHeadList(&sent), OVPN_RX_BUFFER, QueueListEntry));
        }

        // outside the lock: completing a request can dispatch another one to us
        WdfRequestCompleteWithInformation(request, status, filled);
    }
}

_Use_decl_annotations_
NTSTATUS
OvpnPktRead(OVPN_DEVICE* device, WDFREQUEST request)
{
    // too small is refused now rather than when a packet comes
    PVOID out;
    NTSTATUS status = WdfRequestRetrieveOutputBuffer(request, OVPN_PKT_READ_MIN, &out, NULL);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    // Parked, it stays cancellable: an engine that dies takes its reads with it.
    status = WdfRequestForwardToIoQueue(request, device->PendingReadsQueue);
    if (!NT_SUCCESS(status)) {
        LOG_ERROR("WdfRequestForwardToIoQueue failed", TraceLoggingNTStatus(status, "status"));
        return status;
    }

    // A read racing the last close can park after OvpnStopVPN cancelled the others. No new
    // session can have parked a control read meanwhile: SET_MODE waits behind this one.
    OvpnPktDeliver(device, TRUE);

    return STATUS_PENDING;
}

_Use_decl_annotations_
NTSTATUS
OvpnPktWrite(OVPN_DEVICE* device, WDFREQUEST request)
{
    UCHAR* in;
    size_t len;
    NTSTATUS status = WdfRequestRetrieveInputBuffer(request, 20, (PVOID*)&in, &len);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    if (len > OVPN_PKT_WRITE_MAX) {
        return STATUS_INVALID_BUFFER_SIZE;
    }

    // Buffered, so this is our own copy: what is checked here is what is sent below.
    for (size_t off = 0; off < len; ) {
        size_t const pktLen = OvpnPktIpLen(in + off, len - off);
        if (pktLen == 0) {
            return STATUS_INVALID_PARAMETER;
        }

        // the last packet's padding may be missing
        size_t const record = OVPN_PKT_RECORD_SIZE(pktLen);
        off = (record > len - off) ? len : off + record;
    }

    BOOLEAN queued = FALSE;
    for (size_t off = 0; off < len; ) {
        size_t const pktLen = OvpnPktIpLen(in + off, len - off);

        // Bounded by what Windows has yet to take, so a writer cannot grow the pool. Writes
        // come one at a time off the sequential queue, so nothing else moves PktRxWritten.
        OVPN_RX_BUFFER* buffer;
        if ((device->PktRxWritten - (ULONG)ReadNoFence(&device->Stats.ReceivedDataPackets) < OVPN_PKT_QUEUE_LIMIT) &&
            NT_SUCCESS(OvpnRxBufferPoolGet(device->RxBufferPool, &buffer))) {
            RtlCopyMemory(OvpnBufferPut(buffer, pktLen), in + off, pktLen);
            OvpnBufferQueueEnqueue(device->DataRxBufferQueue, &buffer->QueueListEntry);
            device->PktRxWritten++;
            queued = TRUE;
        }
        else {
            InterlockedIncrementNoFence(&device->Stats.LostInDataPackets);
        }

        size_t const record = OVPN_PKT_RECORD_SIZE(pktLen);
        off = (record > len - off) ? len : off + record;
    }

    if (queued) {
        OvpnAdapterNotifyRx(device->Adapter);
    }

    return STATUS_SUCCESS;
}
