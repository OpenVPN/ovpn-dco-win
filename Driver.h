/*
 *  ovpn-dco-win OpenVPN protocol accelerator for Windows
 *
 *  Copyright (C) 2020-2021 OpenVPN Inc <sales@openvpn.net>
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

#pragma once

#include <ntddk.h>
#include <wdf.h>
#include <netadaptercx.h>
#include <initguid.h>
#include <Ndisguid.h>
#include <wsk.h>

#include "adapter.h"
#include "bufferpool.h"
#include "crypto.h"
#include "notifyqueue.h"
#include "rxworkers.h"
#include "socket.h"
#include "trie.h"
#include "uapi\ovpn-dco.h"

extern "C" {
    DRIVER_INITIALIZE DriverEntry;
}

EVT_WDF_DRIVER_DEVICE_ADD OvpnEvtDeviceAdd;

EVT_WDF_IO_QUEUE_IO_READ OvpnEvtIoRead;
EVT_WDF_IO_QUEUE_IO_WRITE OvpnEvtIoWrite;
EVT_WDF_IO_QUEUE_IO_DEVICE_CONTROL OvpnEvtIoDeviceControl;

typedef struct _OVPN_DRIVER {
    WSK_PROVIDER_NPI WskProviderNpi;
    WSK_REGISTRATION WskRegistration;
    WDFDEVICE ControlDevice;
    LONG DeviceCount;
} OVPN_DRIVER, * POVPN_DRIVER;
WDF_DECLARE_CONTEXT_TYPE_WITH_NAME(OVPN_DRIVER, OvpnGetDriverContext)

// Control writes in flight before a writer is made to wait for its own send. Far
// below the pool's own ceiling, so the pool never becomes the thing that stops this.
#define OVPN_TX_CONTROL_INFLIGHT_MAX 1024

struct OVPN_DEVICE {
    EX_SPIN_LOCK SpinLock;

    // WDF handle associated with this context
    WDFDEVICE WdfDevice;

    WDFQUEUE PendingReadsQueue;
    WDFQUEUE PendingWritesQueue;
    WDFQUEUE PendingNotificationRequestsQueue;

    // NEW_PEER request may be enqueued here if TCP connect doesn't finish immediatelly
    WDFQUEUE PendingNewPeerQueue;

    // buffer queue for received decrypted data channel packets
    OVPN_BUFFER_QUEUE DataRxBufferQueue;

    // buffer queue for received control channel packets
    OVPN_BUFFER_QUEUE ControlRxBufferQueue;

    // serializes the control packet handoff with OvpnSocketControlPacketReceived()
    EX_SPIN_LOCK ControlRxLock;

    // pool for OVPN_RX_BUFFER entries
    OVPN_RX_BUFFER_POOL RxBufferPool;

    // buffer pool for encrypted data channel and control channel packets to be sent
    OVPN_TX_BUFFER_POOL TxBufferPool;

    // queue to store pending userspace notifications
    NotifyQueue PendingNotificationsQueue;

    OVPN_STATS Stats;

    // 1 + the processor the NIC's receive thread hands us the tunnel on; 0 before any
    volatile LONG NicRxCpuPlus1;

    // the home core of our queue threads (see OvpnRxQueueChooseHome): as processor indices, for
    // transmit workers to keep off, and as a group affinity, for the transmit queue thread
    volatile ULONG64 RxHomeIndexMask;
    volatile ULONG64 RxHomeAffinity;
    volatile LONG RxHomeGroup;
    // 1 + the NIC receive processor the home core was chosen for; written by the receive queue thread
    ULONG RxHomeForNicPlus1;
    // the receive queue thread's view of the dominant NIC receive core (see OvpnRxQueueHoldHome)
    ULONG RxNicSamplePlus1;
    LONG RxNicScore;

    BCRYPT_ALG_HANDLE AesAlgHandle;
    BCRYPT_ALG_HANDLE ChachaAlgHandle;
    BCRYPT_ALG_HANDLE HkdfAlgHandle;

    // The session's sockets by id, NULL between sessions. A peer holds a reference on
    // the one it sends over, so the transmit path reaches it through the peer and never
    // through here; these slots are for the paths that have no peer to ask. A client
    // and a single-socket server use slot 0 only.
    _Guarded_by_(SpinLock)
    OvpnSocket* SocketSlots[OVPN_SOCKET_SLOTS];

    // Socket ids taken, one bit each: from OVPN_IOCTL_MP_START_VPN_V3 until a stopped
    // socket's close is done, so nothing the old socket received carries a reused id.
    _Guarded_by_(SpinLock)
    ULONG SocketIdsInUse;

    // where the search for a free id starts, so a freed one is the last to come back
    _Guarded_by_(SpinLock)
    UCHAR NextSocketId;

    // bumped when a session's sockets go, so a late close does not free a new session's id
    _Guarded_by_(SpinLock)
    ULONG SocketSession;

    // set when a stopped socket is closed; OVPN_IOCTL_MP_STOP_SOCKET_V3 waits on it
    KEVENT SocketClosedEvent;

    // set by the first OVPN_IOCTL_MP_START_VPN_V3 of a session, which can then add more
    _Guarded_by_(SpinLock)
    BOOLEAN MultiSocket;

    // Every socket is created under this and releases it once it is closed and gone.
    // A socket now outlives the session that opened it, and WSK can call back into
    // this image for as long as one exists, so removal has to wait for them.
    EX_RUNDOWN_REF SocketRundown;

    // The sockets alive on this device, which is how removal reaches a connect that
    // is still in flight. A socket leaves this list before its IRP is freed.
    _Guarded_by_(SpinLock)
    LIST_ENTRY Sockets;

    // Control writes handed to the socket and not yet completed. Userspace is not
    // throttled by the send any more - the write completes as soon as the payload is
    // copied - so this is what stops a writer outrunning the sends and taking the
    // transmit pool with it.
    volatile LONG TxControlInFlight;

    // set while writers are being made to wait, so the log says it once rather than
    // once per write; cleared when the backlog has halved
    volatile LONG TxControlWaiting;

    // Data buffers handed to a worker and not yet returned to the pool. A worker buffer
    // comes back only when its send completes, so this is what the pool cap gates on.
    volatile LONG TxDataInFlight;

    // decrypt received data packets on several cores, deliver them in order
    OVPN_RX_WORKERS RxWorkers;

    _Guarded_by_(SpinLock)
    NETADAPTER Adapter;

    _Guarded_by_(SpinLock)
    RTL_GENERIC_TABLE Peers;

    // a server's peers by their socket and the peer id their packets carry
    _Guarded_by_(SpinLock)
    RTL_GENERIC_TABLE PeersByRxId;

    _Guarded_by_(SpinLock)
    RTL_GENERIC_TABLE PeersByVpn4;

    _Guarded_by_(SpinLock)
    RTL_GENERIC_TABLE PeersByVpn6;

    // a server's peers by their socket and remote address
    _Guarded_by_(SpinLock)
    RTL_GENERIC_TABLE PeersByTransport;

    OVPN_MODE Mode;

    // OVPN_MODE_PKT: what Windows sent to the adapter, held for reads parked on PendingReadsQueue
    EX_SPIN_LOCK PktLock;
    _Guarded_by_(PktLock)
    LIST_ENTRY PktHeld;
    _Guarded_by_(PktLock)
    ULONG PktHeldCount;
    // packets written to Windows, against ReceivedDataPackets for what it has taken
    ULONG PktRxWritten;

    IPTrie IRoutesIPV4;
    IPTrie IRoutesIPV6;
};

typedef OVPN_DEVICE * POVPN_DEVICE;

WDF_DECLARE_CONTEXT_TYPE_WITH_NAME(OVPN_DEVICE, OvpnGetDeviceContext)

// Completes a read request from a queued control packet. Not with ControlRxLock held.
VOID
OvpnCompleteReadFromRxBuffer(_In_ POVPN_DEVICE device, WDFREQUEST request, _In_ OVPN_RX_BUFFER* buffer);

NTSTATUS
OvpnDeviceNotifyPeerDel(POVPN_DEVICE device, INT32 peerId, OVPN_DEL_PEER_REASON reason);

NTSTATUS
OvpnDeviceNotifyPeerFloat(POVPN_DEVICE device, INT32 peerId, PSOCKADDR floatAddr);
