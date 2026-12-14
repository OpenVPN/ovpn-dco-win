/*
 *  ovpn-dco-win OpenVPN protocol accelerator for Windows
 *
 *  Copyright (C) 2026- OpenVPN Inc <sales@openvpn.net>
 *
 *  Author:     Lev Stipakov <lev@openvpn.net>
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

#include "bufferpool.h"

// packets held each way, for reads and for Windows to take, before newer ones are dropped
#define OVPN_PKT_QUEUE_LIMIT 1024

// the largest write taken
#define OVPN_PKT_WRITE_MAX (256 * 1024)

struct OVPN_DEVICE;

// Called as packet mode starts, before the mode is set.
VOID
OvpnPktStart(_In_ OVPN_DEVICE* device);

// Called once the mode is no longer OVPN_MODE_PKT: drops what is held either way.
// OvpnStopVPN cancels the parked reads.
VOID
OvpnPktStop(_In_ OVPN_DEVICE* device);

// Takes a packet Windows sent to the adapter, for userspace to read; FALSE if dropped.
// The buffer is the callee's either way.
_IRQL_requires_max_(DISPATCH_LEVEL)
BOOLEAN
OvpnPktHold(_In_ OVPN_DEVICE* device, _In_ OVPN_RX_BUFFER* buffer);

// Fills parked reads from the held packets. With cancelStopped, cancels them instead once
// packet mode is over: only from a read, which no new session's SET_MODE can overtake.
_IRQL_requires_max_(DISPATCH_LEVEL)
VOID
OvpnPktDeliver(_In_ OVPN_DEVICE* device, BOOLEAN cancelStopped);

// A read in packet mode; STATUS_PENDING once the request is parked
_Must_inspect_result_
NTSTATUS
OvpnPktRead(_In_ OVPN_DEVICE* device, WDFREQUEST request);

// A write in packet mode
_Must_inspect_result_
NTSTATUS
OvpnPktWrite(_In_ OVPN_DEVICE* device, WDFREQUEST request);
