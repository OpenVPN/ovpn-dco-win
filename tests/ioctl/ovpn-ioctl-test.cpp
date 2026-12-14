/*
 * ovpn-ioctl-test - drive the ovpn-dco ioctl surface directly.
 *
 * The stress rig reaches the driver through OpenVPN, so it only ever produces orderings
 * OpenVPN produces, at the rate a TLS handshake allows. This talks to the device itself:
 * malformed buffers, illegal orderings, and peer churn at memory speed rather than
 * handshake speed.
 *
 * The device is exclusive (WdfDeviceInitSetExclusive in Driver.cpp), so this owns it for
 * the duration and cannot run alongside OpenVPN.
 *
 * Run it with Driver Verifier armed. On its own it only reports what the driver returned;
 * the verdict comes from the machine still being alive and the driver unloading cleanly.
 */

#include <winsock2.h>
#include <ws2ipdef.h>
#include <ws2tcpip.h>    // InetPtonA, for --peer
#include <windows.h>
#include <bcrypt.h>     // AES-GCM, for the data packets --mode multisocket sends
#include <iphlpapi.h>   // a second loopback address, for --mode multisocket
#pragma comment(lib, "iphlpapi.lib")

#pragma comment(lib, "bcrypt.lib")
#include <cfgmgr32.h>    // finding a free adapter when the first one is taken
#include <initguid.h>
#include <ndisguid.h>
#pragma comment(lib, "cfgmgr32.lib")
// CTL_CODE and friends. Included explicitly rather than relying on windows.h, which
// leaves it out under WIN32_LEAN_AND_MEAN.
#include <winioctl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <vector>
#include <string>

#include "../../uapi/ovpn-dco.h"

// The data-channel header, copied rather than included: crypto.h is a kernel header and
// will not compile here. A packet starts with one big-endian word, the opcode in the top
// five bits of the first byte and the peer id in the low 24.
#define OVPN_OP_DATA_V2     9
#define OVPN_OPCODE_SHIFT   3
#define OVPN_KEY_ID_MASK    0x07
#define OVPN_PEER_ID_MASK   0x00FFFFFF

// Epoch data keys put a 64 bit packet id straight after the 4 byte header, with the
// epoch in its top 16 bits. The driver looks the epoch up and derives future keys
// before it verifies anything, so a packet that will never decrypt still drives the
// whole ratchet. The lookahead is bounded (FUTURE_EPOCH_KEYS_COUNT in crypto_epoch.h),
// and the arithmetic around that bound is what this aims at.
#define OVPN_DATA_V2_LEN        4
#define FUTURE_EPOCH_KEYS_COUNT 4
#define CRYPTO_OPTIONS_EPOCH    (1<<1)

// The control channel is ReadFile and WriteFile on the same handle. In MP mode a write
// is prefixed with the peer's sockaddr and Driver.cpp switches on sa_family to decide
// how far to skip it, and a read is handed the sockaddr the packet came from followed
// by the packet. OVPN_DCO_MTU_MAX is adapter.h's, the cap a write is refused past.
#define OVPN_DCO_MTU_MAX    1500
// what the driver will queue for a read: bufferpool.h's rx packet buffer
#define OVPN_SOCKET_RX_BUF  2048

#define DEVICE_PATH "\\\\.\\ovpn-dco"

struct Counters;

struct IoctlDef {
    DWORD       code;
    const char* name;
    size_t      inSize;     // 0 when the ioctl takes no input
    size_t      outSize;    // 0 when it returns nothing
    bool        mpOnly;
    bool        p2pOnly;
    bool        blocking;   // may not complete until something else happens
    void        (*values)(HANDLE h, Counters& c);   // its own value mutations, if any
};

static void mutate_start_vpn_v3(HANDLE h, Counters& c);
static void mutate_new_peer_v3(HANDLE h, Counters& c);

// Sizes are what the driver retrieves with WdfRequestRetrieveInputBuffer, so a mutation
// that shortens the buffer should be refused rather than read past.
static const IoctlDef kIoctls[] = {
    { OVPN_IOCTL_NEW_PEER,      "NEW_PEER",      sizeof(OVPN_NEW_PEER),       0,                        false, true,  false },
    { OVPN_IOCTL_GET_STATS,     "GET_STATS",     0,                           sizeof(OVPN_STATS),       false, false, false },
    { OVPN_IOCTL_NEW_KEY,       "NEW_KEY",       sizeof(OVPN_CRYPTO_DATA),    0,                        false, false, false },
    { OVPN_IOCTL_SWAP_KEYS,     "SWAP_KEYS",     0,                           0,                        false, true,  false },
    { OVPN_IOCTL_SET_PEER,      "SET_PEER",      sizeof(OVPN_SET_PEER),       0,                        false, true,  false },
    { OVPN_IOCTL_START_VPN,     "START_VPN",     0,                           0,                        false, true,  false },
    { OVPN_IOCTL_DEL_PEER,      "DEL_PEER",      0,                           0,                        false, true,  false },
    { OVPN_IOCTL_GET_VERSION,   "GET_VERSION",   0,                           sizeof(OVPN_VERSION),     false, false, false },
    { OVPN_IOCTL_NEW_KEY_V2,    "NEW_KEY_V2",    sizeof(OVPN_CRYPTO_DATA_V2), 0,                        false, false, false },
    { OVPN_IOCTL_SET_MODE,      "SET_MODE",      sizeof(OVPN_SET_MODE),       0,                        false, false, false },
    { OVPN_IOCTL_MP_START_VPN,  "MP_START_VPN",  sizeof(OVPN_MP_START_VPN),   0,                        true,  false, false },
    { OVPN_IOCTL_MP_NEW_PEER,   "MP_NEW_PEER",   sizeof(OVPN_MP_NEW_PEER),    0,                        true,  false, false },
    { OVPN_IOCTL_MP_SET_PEER,   "MP_SET_PEER",   sizeof(OVPN_MP_SET_PEER),    0,                        true,  false, false },
    { OVPN_IOCTL_NOTIFY_EVENT,  "NOTIFY_EVENT",  0,                           sizeof(OVPN_NOTIFY_EVENT),false, false, true  },
    { OVPN_IOCTL_MP_DEL_PEER,   "MP_DEL_PEER",   sizeof(OVPN_MP_DEL_PEER),    0,                        true,  false, false },
    { OVPN_IOCTL_MP_SWAP_KEYS,  "MP_SWAP_KEYS",  sizeof(OVPN_MP_SWAP_KEYS),   0,                        true,  false, false },
    { OVPN_IOCTL_MP_ADD_IROUTE, "MP_ADD_IROUTE", sizeof(OVPN_MP_IROUTE),      0,                        true,  false, false },
    { OVPN_IOCTL_MP_DEL_IROUTE, "MP_DEL_IROUTE", sizeof(OVPN_MP_IROUTE),      0,                        true,  false, false },
    { OVPN_IOCTL_GET_PEER_STATS,"GET_PEER_STATS",sizeof(OVPN_GET_PEER_STATS), sizeof(OVPN_PEER_STATS),  true,  false, false },
    { OVPN_IOCTL_MP_START_VPN_V3,"MP_START_VPN_V3",sizeof(OVPN_MP_START_VPN_V3), sizeof(OVPN_MP_START_VPN_V3), true, false, false, mutate_start_vpn_v3 },
    { OVPN_IOCTL_MP_NEW_PEER_V3,"MP_NEW_PEER_V3", sizeof(OVPN_MP_NEW_PEER_V3),  0,                        true,  false, false, mutate_new_peer_v3 },
};

static const size_t kIoctlCount = sizeof(kIoctls) / sizeof(kIoctls[0]);

static unsigned g_seed = 0;

static unsigned rnd()
{
    // xorshift32: small, and reproducible from the seed the run prints
    g_seed ^= g_seed << 13;
    g_seed ^= g_seed >> 17;
    g_seed ^= g_seed << 5;
    return g_seed;
}

static HANDLE open_device()
{
    // Overlapped, so every call can be given a deadline: an ioctl that parks (NOTIFY_EVENT
    // does by design) would otherwise stall the sweep, and one that parks unexpectedly is
    // itself worth reporting rather than hanging on.
    HANDLE h = CreateFileA(DEVICE_PATH, GENERIC_READ | GENERIC_WRITE, 0, NULL,
                           OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OVERLAPPED, NULL);
    if (h == INVALID_HANDLE_VALUE && GetLastError() == ERROR_SHARING_VIOLATION) {
        // the first adapter is someone else's session: try the others
        ULONG len = 0;
        if (CM_Get_Device_Interface_List_SizeW(&len, (LPGUID)&GUID_DEVINTERFACE_NET, NULL,
                                               CM_GET_DEVICE_INTERFACE_LIST_PRESENT) == CR_SUCCESS) {
            std::vector<WCHAR> list(len + 1);
            if (CM_Get_Device_Interface_ListW((LPGUID)&GUID_DEVINTERFACE_NET, NULL, list.data(), len,
                                              CM_GET_DEVICE_INTERFACE_LIST_PRESENT) == CR_SUCCESS) {
                for (WCHAR* p = list.data(); *p && h == INVALID_HANDLE_VALUE; p += wcslen(p) + 1) {
                    size_t l = wcslen(p);
                    if (l >= 9 && !_wcsicmp(p + l - 9, L"\\ovpn-dco"))
                        h = CreateFileW(p, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING,
                                        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OVERLAPPED, NULL);
                }
            }
        }
        if (h == INVALID_HANDLE_VALUE)
            SetLastError(ERROR_SHARING_VIOLATION);
    }
    if (h == INVALID_HANDLE_VALUE) {
        DWORD err = GetLastError();
        fprintf(stderr, "cannot open %s: error %lu%s\n", DEVICE_PATH, err,
                err == ERROR_ACCESS_DENIED ? " (run as administrator)" :
                err == ERROR_SHARING_VIOLATION ? " (the device is exclusive; stop openvpn)" : "");
    }
    return h;
}

// A call that pended past its deadline. Reported rather than waited on, and cancelled so
// the sweep can carry on; cancelling a pended request also exercises the driver's own
// cancel path, which is where lost-wakeup bugs live.
#define CALL_PENDED 0xFFFFFFFF

// Counted per control code, not in total: NOTIFY_EVENT parking is by design, anything
// else pending for two seconds is a finding, and one number cannot tell them apart.
static LONG g_pended[64];

static int pended_slot(DWORD code) { return (int)((code >> 2) & 63); }

// One ioctl with an arbitrary buffer. Never asserts on the status: a refusal is the
// correct answer to most of what this sends, and the driver is free to choose which.
static DWORD call(HANDLE h, DWORD code, void* in, DWORD inLen, void* out, DWORD outLen)
{
    OVERLAPPED ov;
    memset(&ov, 0, sizeof(ov));
    ov.hEvent = CreateEvent(NULL, TRUE, FALSE, NULL);
    if (!ov.hEvent)
        return GetLastError();

    DWORD returned = 0, err = 0;
    if (DeviceIoControl(h, code, in, inLen, out, outLen, &returned, &ov)) {
        CloseHandle(ov.hEvent);
        return 0;
    }

    err = GetLastError();
    if (err != ERROR_IO_PENDING) {
        CloseHandle(ov.hEvent);
        return err;
    }

    if (WaitForSingleObject(ov.hEvent, 2000) == WAIT_OBJECT_0) {
        err = GetOverlappedResult(h, &ov, &returned, FALSE) ? 0 : GetLastError();
    } else {
        CancelIoEx(h, &ov);
        GetOverlappedResult(h, &ov, &returned, TRUE);
        InterlockedIncrement(&g_pended[pended_slot(code)]);
        err = CALL_PENDED;
    }
    CloseHandle(ov.hEvent);
    return err;
}

struct Counters {
    unsigned calls;
    unsigned refused;
    unsigned accepted;
    unsigned pended;
};

// Buffer shapes, which is where this driver's input-validation bugs have actually been:
// a short input buffer read past its end, and an output buffer whose padding went back
// to userspace. Anything other than a refusal for a truncated input is worth a look.
static void mutate_sizes(HANDLE h, const IoctlDef& def, Counters& c)
{
    std::vector<unsigned char> in(def.inSize ? def.inSize * 2 : 64, 0);
    std::vector<unsigned char> out(def.outSize ? def.outSize * 2 : 64, 0);

    std::vector<DWORD> inLens;
    inLens.push_back(0);
    if (def.inSize > 0) {
        inLens.push_back(1);
        if (def.inSize > 2)
            inLens.push_back((DWORD)(def.inSize - 1));
        inLens.push_back((DWORD)def.inSize);
        inLens.push_back((DWORD)(def.inSize + 1));
        inLens.push_back((DWORD)(def.inSize * 2));
    }

    std::vector<DWORD> outLens;
    outLens.push_back(0);
    if (def.outSize > 0) {
        outLens.push_back(1);
        if (def.outSize > 2)
            outLens.push_back((DWORD)(def.outSize - 1));
        outLens.push_back((DWORD)def.outSize);
        outLens.push_back((DWORD)(def.outSize * 2));
    }

    for (size_t i = 0; i < inLens.size(); i++) {
        for (size_t j = 0; j < outLens.size(); j++) {
            // A blocking ioctl with a legal buffer parks until something wakes it, which
            // would stall the sweep; only its malformed shapes are interesting here.
            if (def.blocking && outLens[j] >= def.outSize)
                continue;

            // fill with noise so a read past the end has something recognisable in it
            for (size_t k = 0; k < in.size(); k++)
                in[k] = (unsigned char)rnd();

            DWORD err = call(h, def.code, inLens[i] ? in.data() : NULL, inLens[i],
                             outLens[j] ? out.data() : NULL, outLens[j]);
            c.calls++;
            if (err == CALL_PENDED)
                c.pended++;
            else if (err)
                c.refused++;
            else {
                c.accepted++;
                // Accepting a buffer shorter than the struct the driver reads is the
                // shape of a read past the end, so name it rather than counting it.
                if (def.inSize && inLens[i] < def.inSize)
                    printf("  ! %s accepted a %lu-byte input, struct is %zu\n",
                           def.name, inLens[i], def.inSize);
                if (def.outSize && outLens[j] < def.outSize && outLens[j] != 0)
                    printf("  ! %s accepted a %lu-byte output, struct is %zu\n",
                           def.name, outLens[j], def.outSize);
            }
        }
    }
}

// NULL pointers with a non-zero length, which the IO manager should catch before the
// driver sees them, and a length that would overflow a size calculation.
static void mutate_pointers(HANDLE h, const IoctlDef& def, Counters& c)
{
    unsigned char scratch[256] = { 0 };

    DWORD err = call(h, def.code, NULL, (DWORD)(def.inSize ? def.inSize : 16), NULL, 0);
    c.calls++; if (err == CALL_PENDED) c.pended++; else if (err) c.refused++; else c.accepted++;

    err = call(h, def.code, scratch, sizeof(scratch), NULL, 0xFFFFFFF0);
    c.calls++; if (err == CALL_PENDED) c.pended++; else if (err) c.refused++; else c.accepted++;

    err = call(h, def.code, scratch, 0xFFFFFFF0, scratch, sizeof(scratch));
    c.calls++; if (err == CALL_PENDED) c.pended++; else if (err) c.refused++; else c.accepted++;
}

// Well-formed buffers carrying values outside what the driver should accept. These are
// the ones where a refusal is a judgement call rather than obvious, so the run reports
// what happened instead of deciding.
static void mutate_values(HANDLE h, const IoctlDef& def, Counters& c)
{
    if (def.values != NULL) {
        def.values(h, c);
        return;
    }

    if (def.code == OVPN_IOCTL_SET_MODE) {
        for (int m = -1; m <= 3; m++) {
            OVPN_SET_MODE sm;
            sm.Mode = (OVPN_MODE)m;
            DWORD err = call(h, def.code, &sm, sizeof(sm), NULL, 0);
            c.calls++; if (err == CALL_PENDED) c.pended++; else if (err) c.refused++; else c.accepted++;
            if (!err && (m < 0 || m > 1))
                printf("  ! SET_MODE accepted mode %d\n", m);
        }
        return;
    }

    if (def.code == OVPN_IOCTL_MP_DEL_PEER || def.code == OVPN_IOCTL_MP_SWAP_KEYS) {
        const int ids[] = { -1, 0, 1, 0x7FFFFFFF, (int)0x80000000 };
        for (size_t i = 0; i < sizeof(ids) / sizeof(ids[0]); i++) {
            OVPN_MP_DEL_PEER d;
            d.PeerId = ids[i];
            DWORD err = call(h, def.code, &d, sizeof(d), NULL, 0);
            c.calls++; if (err == CALL_PENDED) c.pended++; else if (err) c.refused++; else c.accepted++;
        }
        return;
    }

    if (def.code == OVPN_IOCTL_MP_ADD_IROUTE || def.code == OVPN_IOCTL_MP_DEL_IROUTE) {
        const int netbits[] = { -1, 0, 24, 32, 33, 128, 129, 0x7FFFFFFF };
        for (size_t i = 0; i < sizeof(netbits) / sizeof(netbits[0]); i++) {
            for (int v6 = 0; v6 <= 1; v6++) {
                OVPN_MP_IROUTE r;
                memset(&r, 0, sizeof(r));
                r.Netbits = netbits[i];
                r.IPv6 = v6;
                r.PeerId = (int)(rnd() % 64);
                DWORD err = call(h, def.code, &r, sizeof(r), NULL, 0);
                c.calls++; if (err == CALL_PENDED) c.pended++; else if (err) c.refused++; else c.accepted++;
                int max = v6 ? 128 : 32;
                if (!err && (netbits[i] < 0 || netbits[i] > max))
                    printf("  ! %s accepted netbits %d for IPv%d\n",
                           def.name, netbits[i], v6 ? 6 : 4);
            }
        }
        return;
    }

    if (def.code == OVPN_IOCTL_NEW_KEY_V2) {
        const unsigned char keyLens[] = { 0, 1, 15, 16, 17, 24, 31, 32, 33, 255 };
        for (size_t i = 0; i < sizeof(keyLens) / sizeof(keyLens[0]); i++) {
            OVPN_CRYPTO_DATA_V2 k;
            memset(&k, 0, sizeof(k));
            k.V1.Encrypt.KeyLen = keyLens[i];
            k.V1.Decrypt.KeyLen = keyLens[i];
            k.V1.CipherAlg = OVPN_CIPHER_ALG_AES_GCM;
            k.V1.KeySlot = OVPN_KEY_SLOT_PRIMARY;
            k.V1.PeerId = (int)(rnd() % 64);
            DWORD err = call(h, def.code, &k, sizeof(k), NULL, 0);
            c.calls++; if (err == CALL_PENDED) c.pended++; else if (err) c.refused++; else c.accepted++;
            if (!err && keyLens[i] != 16 && keyLens[i] != 24 && keyLens[i] != 32)
                printf("  ! NEW_KEY_V2 accepted KeyLen %u\n", keyLens[i]);
        }
        // cipher algorithms past the end of the enum
        for (int alg = -1; alg <= 4; alg++) {
            OVPN_CRYPTO_DATA_V2 k;
            memset(&k, 0, sizeof(k));
            k.V1.Encrypt.KeyLen = 32;
            k.V1.Decrypt.KeyLen = 32;
            k.V1.CipherAlg = (OVPN_CIPHER_ALG)alg;
            DWORD err = call(h, def.code, &k, sizeof(k), NULL, 0);
            c.calls++; if (err == CALL_PENDED) c.pended++; else if (err) c.refused++; else c.accepted++;
        }
        return;
    }

    // Anything with a sockaddr in it: the family field decides how far the driver reads.
    if (def.code == OVPN_IOCTL_MP_NEW_PEER || def.code == OVPN_IOCTL_NEW_PEER ||
        def.code == OVPN_IOCTL_MP_START_VPN) {
        const unsigned short families[] = { 0, AF_INET, AF_INET6, AF_UNIX, 0xFFFF, 1234 };
        for (size_t i = 0; i < sizeof(families) / sizeof(families[0]); i++) {
            unsigned char buf[512];
            memset(buf, 0, sizeof(buf));
            // both the local and the remote sockaddr start at a known offset
            *(unsigned short*)buf = families[i];
            *(unsigned short*)(buf + sizeof(SOCKADDR_IN6)) = families[i];
            DWORD err = call(h, def.code, buf, (DWORD)def.inSize, NULL, 0);
            c.calls++; if (err == CALL_PENDED) c.pended++; else if (err) c.refused++; else c.accepted++;
        }
    }
}

/* ---------------------------------------------------------------------------
 * churn: several threads on the one handle, because the bugs this driver has
 * actually had were lifecycle races rather than bad input. A peer is created and
 * destroyed while another thread installs keys for it, a third moves its routes,
 * a fourth reads its stats, and datagrams for it keep arriving throughout.
 * ------------------------------------------------------------------------- */

static volatile LONG g_stop = 0;
static LONG g_ops[12];
// Counted so a run can show a path was reached rather than assumed: no expiries means
// the timer never freed a peer, and no epoch keys means the crafted packet ids drove
// nothing.
static LONG g_expired;
static LONG g_ctrlRead;
static LONG g_ctrlWritten;
static LONG g_epochKeysTaken;
static LONG g_epochKeysRefused;

#define PEER_SPACE 64           // small, so ids are reused constantly
// The top of the id space is left to the driver: those peers get a short keepalive and
// are never deleted by hand, so the timer expires them and the free runs from the timer
// rather than from an ioctl. That is a different path, and it has had a use after free.
#define EXPIRY_LANE_FIRST 48

struct ThreadArg {
    HANDLE   h;
    unsigned seed;
    int      slot;
    USHORT   port;
};

static unsigned trnd(unsigned* seed)
{
    unsigned x = *seed;
    x ^= x << 13; x ^= x >> 17; x ^= x << 5;
    *seed = x ? x : 1;
    return *seed;
}

static void fill_sockaddr(SOCKADDR_IN* sa, ULONG addr, USHORT port)
{
    memset(sa, 0, sizeof(*sa));
    sa->sin_family = AF_INET;
    sa->sin_port = htons(port);
    sa->sin_addr.s_addr = htonl(addr);
}

static void tally(Counters& c, DWORD err)
{
    c.calls++;
    if (err == CALL_PENDED) c.pended++; else if (err) c.refused++; else c.accepted++;
}

// Only UDP may be added; a socket id returned must be one OVPN_MP_MAX_SOCKETS allows.
static void mutate_start_vpn_v3(HANDLE h, Counters& c)
{
    const int protos[] = { -1, OVPN_PROTO_UDP, OVPN_PROTO_TCP, 2, 0x7FFFFFFF };
    for (int proto : protos) {
        OVPN_MP_START_VPN_V3 sv, out;
        memset(&sv, 0, sizeof(sv));
        memset(&out, 0, sizeof(out));
        fill_sockaddr((SOCKADDR_IN*)&sv.ListenAddress, 0x7F000001, 0);
        sv.Proto = (OVPN_PROTO)proto;
        DWORD err = call(h, OVPN_IOCTL_MP_START_VPN_V3, &sv, sizeof(sv), &out, sizeof(out));
        tally(c, err);
        if (!err && proto != OVPN_PROTO_UDP)
            printf("  ! MP_START_VPN_V3 accepted proto %d\n", proto);
        if (!err && (out.SocketId < 0 || out.SocketId >= OVPN_MP_MAX_SOCKETS))
            printf("  ! MP_START_VPN_V3 returned socket id %d\n", out.SocketId);
    }
}

// Socket ids either side of the range, and the sockaddr families the V1 part carries.
static void mutate_new_peer_v3(HANDLE h, Counters& c)
{
    const int ids[] = { -1, 0, OVPN_MP_MAX_SOCKETS - 1, OVPN_MP_MAX_SOCKETS, 0x7FFFFFFF, (int)0x80000000 };
    int peerId = 1000;
    for (int id : ids) {
        OVPN_MP_NEW_PEER_V3 np;
        memset(&np, 0, sizeof(np));
        fill_sockaddr((SOCKADDR_IN*)&np.V1.Local, 0, 0);
        fill_sockaddr((SOCKADDR_IN*)&np.V1.Remote, 0x7F000001, (USHORT)(40000 + peerId));
        np.RxId = np.TxId = peerId;
        np.V1.PeerId = peerId++;
        np.SocketId = id;
        DWORD err = call(h, OVPN_IOCTL_MP_NEW_PEER_V3, &np, sizeof(np), NULL, 0);
        tally(c, err);
        if (!err && (id < 0 || id >= OVPN_MP_MAX_SOCKETS))
            printf("  ! MP_NEW_PEER_V3 accepted socket id %d\n", id);
    }

    const unsigned short families[] = { 0, AF_INET, AF_INET6, AF_UNIX, 0xFFFF, 1234 };
    for (unsigned short family : families) {
        OVPN_MP_NEW_PEER_V3 np;
        memset(&np, 0, sizeof(np));
        np.V1.Local.Addr4.sin_family = family;
        np.V1.Remote.Addr4.sin_family = family;
        np.RxId = np.TxId = peerId;
        np.V1.PeerId = peerId++;
        tally(c, call(h, OVPN_IOCTL_MP_NEW_PEER_V3, &np, sizeof(np), NULL, 0));
    }
}

// ReadFile and WriteFile on the device, with the same deadline the ioctls get. A read
// parks until a control packet arrives, so a timeout here is the design rather than a
// finding — but the cancel that follows is a path of its own, and it runs against the
// lock the receive side takes to hand a packet to a parked reader.
static DWORD rw_dev(HANDLE h, void* buf, DWORD len, bool write, DWORD* got)
{
    OVERLAPPED ov;
    memset(&ov, 0, sizeof(ov));
    ov.hEvent = CreateEvent(NULL, TRUE, FALSE, NULL);
    if (!ov.hEvent)
        return GetLastError();

    DWORD done = 0, err = 0;
    BOOL ok = write ? WriteFile(h, buf, len, &done, &ov) : ReadFile(h, buf, len, &done, &ov);
    if (!ok) {
        err = GetLastError();
        if (err == ERROR_IO_PENDING) {
            if (WaitForSingleObject(ov.hEvent, 2000) == WAIT_OBJECT_0) {
                err = GetOverlappedResult(h, &ov, &done, FALSE) ? 0 : GetLastError();
            } else {
                CancelIoEx(h, &ov);
                GetOverlappedResult(h, &ov, &done, TRUE);
                err = CALL_PENDED;
            }
        }
    }
    if (got)
        *got = done;
    CloseHandle(ov.hEvent);
    return err;
}

static DWORD WINAPI thread_peers(LPVOID p)
{
    ThreadArg* a = (ThreadArg*)p;
    while (!g_stop) {
        int id = (int)(trnd(&a->seed) % PEER_SPACE);
        bool expiryLane = id >= EXPIRY_LANE_FIRST;
        if (expiryLane || (trnd(&a->seed) & 1)) {
            OVPN_MP_NEW_PEER np;
            memset(&np, 0, sizeof(np));
            fill_sockaddr((SOCKADDR_IN*)&np.Local, INADDR_ANY, a->port);
            fill_sockaddr((SOCKADDR_IN*)&np.Remote, 0x0A000001 + id, (USHORT)(40000 + id));
            np.VpnAddr4.S_un.S_addr = htonl(0x0A580000 + id);
            np.PeerId = id;
            DWORD err = call(a->h, OVPN_IOCTL_MP_NEW_PEER, &np, sizeof(np), NULL, 0);
            // Only on a peer that is actually new: MP_SET_PEER restarts the receive
            // timer, so re-arming an existing lane peer every pass would keep it alive
            // for the whole run and nothing would ever expire.
            if (expiryLane && err == 0) {
                OVPN_MP_SET_PEER sp;
                sp.PeerId = id;
                sp.KeepaliveInterval = 1;
                sp.KeepaliveTimeout = 2;
                sp.MSS = 0;
                call(a->h, OVPN_IOCTL_MP_SET_PEER, &sp, sizeof(sp), NULL, 0);
            }
        } else {
            OVPN_MP_DEL_PEER dp;
            dp.PeerId = id;
            call(a->h, OVPN_IOCTL_MP_DEL_PEER, &dp, sizeof(dp), NULL, 0);
        }
        InterlockedIncrement(&g_ops[a->slot]);
    }
    return 0;
}

static DWORD WINAPI thread_keys(LPVOID p)
{
    ThreadArg* a = (ThreadArg*)p;
    while (!g_stop) {
        int id = (int)(trnd(&a->seed) % PEER_SPACE);
        if (trnd(&a->seed) & 1) {
            OVPN_CRYPTO_DATA_V2 k;
            memset(&k, 0, sizeof(k));
            k.V1.PeerId = id;
            k.V1.CipherAlg = OVPN_CIPHER_ALG_AES_GCM;
            k.V1.KeySlot = (trnd(&a->seed) & 1) ? OVPN_KEY_SLOT_SECONDARY : OVPN_KEY_SLOT_PRIMARY;
            // Half of them epoch keys, so both the ratchet and the plain packet id path
            // are live at once and a peer id can be reused across the two.
            bool epochKey = (trnd(&a->seed) & 1) != 0;
            if (epochKey)
                k.CryptoOptions |= CRYPTO_OPTIONS_EPOCH;
            k.V1.KeyId = (UCHAR)(trnd(&a->seed) & 7);
            k.V1.Encrypt.KeyLen = 32;
            k.V1.Decrypt.KeyLen = 32;
            for (int i = 0; i < 32; i++) {
                k.V1.Encrypt.Key[i] = (unsigned char)trnd(&a->seed);
                k.V1.Decrypt.Key[i] = (unsigned char)trnd(&a->seed);
            }
            DWORD kerr = call(a->h, OVPN_IOCTL_NEW_KEY_V2, &k, sizeof(k), NULL, 0);
            if (epochKey)
                InterlockedIncrement(kerr ? &g_epochKeysRefused : &g_epochKeysTaken);
        } else {
            OVPN_MP_SWAP_KEYS sk;
            sk.PeerId = id;
            call(a->h, OVPN_IOCTL_MP_SWAP_KEYS, &sk, sizeof(sk), NULL, 0);
        }
        InterlockedIncrement(&g_ops[a->slot]);
    }
    return 0;
}

static DWORD WINAPI thread_routes(LPVOID p)
{
    ThreadArg* a = (ThreadArg*)p;
    while (!g_stop) {
        OVPN_MP_IROUTE r;
        memset(&r, 0, sizeof(r));
        r.PeerId = (int)(trnd(&a->seed) % PEER_SPACE);
        // deliberately overlapping prefixes, so ownership keeps moving between peers
        r.Netbits = (int)(16 + trnd(&a->seed) % 17);
        r.Addr.Addr4.S_un.S_addr = htonl(0x0A5A0000 | (trnd(&a->seed) & 0xFFFF));
        call(a->h, (trnd(&a->seed) & 1) ? OVPN_IOCTL_MP_ADD_IROUTE : OVPN_IOCTL_MP_DEL_IROUTE,
             &r, sizeof(r), NULL, 0);
        InterlockedIncrement(&g_ops[a->slot]);
    }
    return 0;
}

static DWORD WINAPI thread_stats(LPVOID p)
{
    ThreadArg* a = (ThreadArg*)p;
    OVPN_STATS st;
    OVPN_PEER_STATS ps;
    while (!g_stop) {
        unsigned pick = trnd(&a->seed) % 3;
        if (pick == 0) {
            call(a->h, OVPN_IOCTL_GET_STATS, NULL, 0, &st, sizeof(st));
        } else if (pick == 1) {
            OVPN_GET_PEER_STATS gs;
            gs.PeerId = (int)(trnd(&a->seed) % PEER_SPACE);
            call(a->h, OVPN_IOCTL_GET_PEER_STATS, &gs, sizeof(gs), &ps, sizeof(ps));
        } else {
            OVPN_MP_SET_PEER sp;
            // not the expiry lane: a random timeout of up to two minutes would re-arm
            // those peers past the end of the run
            sp.PeerId = (int)(trnd(&a->seed) % EXPIRY_LANE_FIRST);
            sp.KeepaliveInterval = (LONG)(trnd(&a->seed) % 30);
            sp.KeepaliveTimeout = (LONG)(trnd(&a->seed) % 120);
            sp.MSS = (LONG)(1000 + trnd(&a->seed) % 400);
            call(a->h, OVPN_IOCTL_MP_SET_PEER, &sp, sizeof(sp), NULL, 0);
        }
        InterlockedIncrement(&g_ops[a->slot]);
    }
    return 0;
}

// The notify queue is its own surface: a reader parked on it while peers are deleted
// under it is what a userspace server does, and the control path has had a lost wakeup
// before. Every call carries the usual deadline, so a missed wakeup shows as a timeout
// rather than as a hang.
static DWORD WINAPI thread_notify(LPVOID p)
{
    ThreadArg* a = (ThreadArg*)p;
    OVPN_NOTIFY_EVENT ev;
    while (!g_stop) {
        if (call(a->h, OVPN_IOCTL_NOTIFY_EVENT, NULL, 0, &ev, sizeof(ev)) == 0 &&
            ev.Cmd == OVPN_CMD_DEL_PEER && ev.DelPeerReason == OVPN_DEL_PEER_REASON_EXPIRED)
            InterlockedIncrement(&g_expired);
        InterlockedIncrement(&g_ops[a->slot]);
    }
    return 0;
}

// Control-channel writes. The sockaddr prefix is what this aims at: a buffer holding
// sa_family and nothing else, one exactly the length of the prefix so no payload is
// left, an AF_INET6 family over an AF_INET-sized buffer, families the switch does not
// know, and payloads either side of the MTU cap. The driver decides how far to read
// from the family the caller supplied, which is the shape of a past finding here.
static DWORD WINAPI thread_ctrl_tx(LPVOID p)
{
    ThreadArg* a = (ThreadArg*)p;
    unsigned char buf[sizeof(SOCKADDR_IN6) + OVPN_DCO_MTU_MAX + 64];
    const DWORD hdr = (DWORD)sizeof(SOCKADDR_IN);

    while (!g_stop) {
        SOCKADDR_IN sa;
        // loopback discard, so a write the driver accepts leaves the machine alone and
        // does not arrive back at its own listen port
        fill_sockaddr(&sa, 0x7F000001, (USHORT)9);
        memcpy(buf, &sa, sizeof(sa));
        for (size_t i = hdr; i < sizeof(buf); i++)
            buf[i] = (unsigned char)trnd(&a->seed);

        DWORD len;
        switch (trnd(&a->seed) % 8) {
        case 0: len = sizeof(USHORT); break;                  // sa_family, nothing else
        case 1: len = hdr; break;                             // the prefix and no payload
        case 2: len = hdr - 1; break;                         // one short of the prefix
        case 3:                                               // v6 family over a v4 buffer
            ((SOCKADDR*)buf)->sa_family = AF_INET6;
            len = hdr + 8;
            break;
        case 4:                                               // a family the switch refuses
            ((SOCKADDR*)buf)->sa_family = (USHORT)trnd(&a->seed);
            len = hdr + 16;
            break;
        case 5: len = hdr + OVPN_DCO_MTU_MAX; break;          // at the cap
        case 6: len = hdr + OVPN_DCO_MTU_MAX + 1; break;      // past it
        default: len = hdr + 1 + (DWORD)(trnd(&a->seed) % 512); break;
        }

        if (rw_dev(a->h, buf, len, true, NULL) == 0)
            InterlockedIncrement(&g_ctrlWritten);
        InterlockedIncrement(&g_ops[a->slot]);
    }
    return 0;
}

// Control-channel reads, which is where the lost wakeup lived: the read parks itself on
// PendingReadsQueue and then re-checks the queue under ControlRxLock, while the receive
// side takes the same lock to either hand the packet to a parked reader or queue it.
// Both sides run continuously here, since the traffic thread sends control packets too.
static DWORD WINAPI thread_ctrl_rx(LPVOID p)
{
    ThreadArg* a = (ThreadArg*)p;
    unsigned char buf[OVPN_SOCKET_RX_BUF];

    while (!g_stop) {
        // now and then a buffer too small for what is queued, which the driver has to
        // refuse without losing either the packet or the request
        DWORD want = (trnd(&a->seed) % 8 == 0)
            ? (DWORD)(1 + trnd(&a->seed) % 16) : (DWORD)sizeof(buf);
        DWORD got = 0;
        if (rw_dev(a->h, buf, want, false, &got) == 0)
            InterlockedIncrement(&g_ctrlRead);
        InterlockedIncrement(&g_ops[a->slot]);
    }
    return 0;
}

// Datagrams that will never decrypt, which is the point: they still drive the receive
// path, the peer lookup and the loss counters while peers are being freed underneath.
// No handshake, no crypto and no far end needed.
static DWORD WINAPI thread_traffic(LPVOID p)
{
    ThreadArg* a = (ThreadArg*)p;
    SOCKET s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (s == INVALID_SOCKET)
        return 0;

    SOCKADDR_IN to;
    fill_sockaddr(&to, 0x7F000001, a->port);

    unsigned char pkt[256];
    while (!g_stop) {
        UINT32 peerId = trnd(&a->seed) % PEER_SPACE;
        // The driver calls anything that is not DATA_V2 a control packet. Rarely, so the
        // control queue stays near empty and the reader actually parks — which is the
        // race worth having. A flood instead just queues buffers: nothing reads them
        // faster than they arrive, and the pool grows to MAX_POOL_SIZE (bufferpool.cpp).
        static const UCHAR kControlOps[] = { 1, 2, 3, 4, 5, 7, 8, 10 };
        UCHAR op;
        if (trnd(&a->seed) % 256 == 0)
            op = (UCHAR)(kControlOps[trnd(&a->seed) % 8] << OVPN_OPCODE_SHIFT);
        else
            op = (UCHAR)((OVPN_OP_DATA_V2 << OVPN_OPCODE_SHIFT) | (trnd(&a->seed) & OVPN_KEY_ID_MASK));
        UINT32 hdr = ((UINT32)op << 24) | (peerId & OVPN_PEER_ID_MASK);
        pkt[0] = (unsigned char)(hdr >> 24);
        pkt[1] = (unsigned char)(hdr >> 16);
        pkt[2] = (unsigned char)(hdr >> 8);
        pkt[3] = (unsigned char)hdr;
        for (size_t i = 4; i < sizeof(pkt); i++)
            pkt[i] = (unsigned char)trnd(&a->seed);

        // A packet id whose epoch lands on, around and far past the lookahead: the
        // current key, the retiring one, each of the future keys, the first epoch
        // beyond them, and the ends of the range where the bound is computed.
        UINT16 epoch;
        switch (trnd(&a->seed) % 8) {
        case 0:  epoch = 0; break;                                      // refused outright
        case 1:  epoch = 0xFFFF; break;                                 // top of the range
        case 2:  epoch = (UINT16)(0xFFFF - (trnd(&a->seed) % 8)); break; // just under it
        default: epoch = (UINT16)(1 + trnd(&a->seed) % (FUTURE_EPOCH_KEYS_COUNT * 3));
        }
        UINT64 pid = ((UINT64)epoch << 48) | (trnd(&a->seed) & 0xFFFFFFFF);
        for (int b = 0; b < 8; b++)
            pkt[OVPN_DATA_V2_LEN + b] = (unsigned char)(pid >> (56 - 8 * b));
        int len = 4 + (int)(trnd(&a->seed) % (sizeof(pkt) - 4));
        sendto(s, (const char*)pkt, len, 0, (SOCKADDR*)&to, sizeof(to));
        InterlockedIncrement(&g_ops[a->slot]);
    }
    closesocket(s);
    return 0;
}

// Packets sent *into* the tunnel, which is the other half of the data path and the one
// the ioctls alone never reach. OvpnEvtTxQueueAdvance looks the destination up with
// OvpnFindPeerVPN4 and then, failing that, in the route trie (txqueue.cpp) — and that
// lookup runs while the routes thread is moving prefixes between peers underneath it.
//
// The encrypt afterwards fails, because these peers hold no usable key. That is fine:
// the lookup is the part worth stressing.
static bool configure_adapter(void)
{
    // Done with PowerShell rather than the IP Helper API: three lines here against a
    // page of GetAdaptersAddresses, for something that runs once per run.
    int rc = system("powershell -NoProfile -Command \""
        "$i = Get-NetAdapter | Where-Object { $_.InterfaceDescription -like '*Data Channel Offload*' } |"
        " Select-Object -First 1;"
        "if (-not $i) { exit 1 };"
        "Remove-NetIPAddress -InterfaceIndex $i.ifIndex -Confirm:$false -ErrorAction SilentlyContinue;"
        "New-NetIPAddress -InterfaceIndex $i.ifIndex -IPAddress 10.88.0.1 -PrefixLength 24"
        " -ErrorAction SilentlyContinue | Out-Null;"
        "New-NetRoute -InterfaceIndex $i.ifIndex -DestinationPrefix 10.90.0.0/16"
        " -NextHop 0.0.0.0 -Confirm:$false -ErrorAction SilentlyContinue | Out-Null;"
        "exit 0\" >NUL 2>&1");
    return rc == 0;
}

static DWORD WINAPI thread_tx(LPVOID p)
{
    ThreadArg* a = (ThreadArg*)p;
    SOCKET s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (s == INVALID_SOCKET)
        return 0;

    unsigned char payload[512];
    memset(payload, 0x5A, sizeof(payload));

    while (!g_stop) {
        SOCKADDR_IN to;
        if (trnd(&a->seed) & 1) {
            // a peer's own VPN address, so the peer table is consulted
            fill_sockaddr(&to, 0x0A580000 + (trnd(&a->seed) % PEER_SPACE), 9999);
        } else {
            // somewhere in the iroute range, so the route trie is consulted instead
            fill_sockaddr(&to, 0x0A5A0000 | (trnd(&a->seed) & 0xFFFF), 9999);
        }
        int len = 1 + (int)(trnd(&a->seed) % (sizeof(payload) - 1));
        sendto(s, (const char*)payload, len, 0, (SOCKADDR*)&to, sizeof(to));
        InterlockedIncrement(&g_ops[a->slot]);
    }
    closesocket(s);
    return 0;
}

// A deliberate repro for the deadlock this rig found. OvpnEvtIoWrite holds
// device->SpinLock *shared* across OvpnSocketSend (Driver.cpp:238 to :345). A write
// addressed to one of the machine's own addresses on the driver's own port is
// delivered by tcpip inline, on the sending thread, so the driver re-enters its own
// receive path and OvpnFindPeer asks for the same lock shared again. That nested
// acquire is safe on its own, but EX_SPIN_LOCK prefers writers: with a peer add or
// delete waiting for the lock exclusive, the second shared acquire queues behind it,
// the writer waits for the first one to be released, and neither ever moves.
//
// So it needs both halves, which is why the peers thread runs alongside. On a driver
// that still holds the lock across the send, this wedges the machine: several cores
// spinning at DISPATCH, no bugcheck, no recovery. It is kept out of the CI modes for
// that reason and has to be asked for by name.
static int run_selfsend(HANDLE h, int seconds, USHORT port, bool churn, bool control)
{
    OVPN_SET_MODE sm;
    sm.Mode = OVPN_MODE_MP;
    if (call(h, OVPN_IOCTL_SET_MODE, &sm, sizeof(sm), NULL, 0)) {
        fprintf(stderr, "SET_MODE(MP) refused; is something else holding the device?\n");
        return 1;
    }

    OVPN_MP_START_VPN sv, svOut;
    memset(&sv, 0, sizeof(sv));
    fill_sockaddr((SOCKADDR_IN*)&sv.ListenAddress, INADDR_ANY, port);
    DWORD err = call(h, OVPN_IOCTL_MP_START_VPN, &sv, sizeof(sv), &svOut, sizeof(svOut));
    if (err) {
        fprintf(stderr, "MP_START_VPN on port %u refused: error %lu\n", port, err);
        return 1;
    }

    printf("== writing to the driver's own listen port (127.0.0.1:%u) while peers churn\n", port);
    printf("   an unfixed driver deadlocks here: the machine stops answering and stays that\n"
           "   way, with no bugcheck. That is the finding, not anything printed below.\n");
    fflush(stdout);

    // The other half of the cycle: somebody asking for the lock exclusive. Without it
    // the nested shared acquire simply succeeds, which is what --no-churn demonstrates
    // and why this is a race rather than a hang every time.
    ThreadArg pressure;
    pressure.h = h;
    pressure.seed = g_seed ? g_seed : 1;
    pressure.slot = 0;
    pressure.port = port;
    HANDLE peersThread = churn ? CreateThread(NULL, 0, thread_peers, &pressure, 0, NULL) : NULL;
    // With a control opcode the packet comes back through the control receive path and
    // completes a parked read. Completing a request can make the framework dispatch the
    // next one to us, and if that one takes the lock exclusive while this thread still
    // holds it shared, the deadlock needs no second thread at all.
    ThreadArg reader;
    reader.h = h;
    reader.seed = (g_seed ? g_seed : 1) * 2654435761u;
    reader.slot = 1;
    reader.port = port;
    HANDLE readerThread = control ? CreateThread(NULL, 0, thread_ctrl_rx, &reader, 0, NULL) : NULL;
    if (!churn)
        puts("   --no-churn: nothing takes the lock exclusive, so this should survive");

    SOCKADDR_IN self;
    fill_sockaddr(&self, 0x7F000001, port);

    unsigned char msg[sizeof(SOCKADDR_IN) + 64];
    memcpy(msg, &self, sizeof(self));
    // DATA_V2, not a control opcode: only the data path looks a peer up, and that
    // lookup is what takes device->SpinLock shared a second time. A control packet
    // comes back in through OvpnSocketControlPacketReceived, which takes ControlRxLock
    // and nothing else, so it re-enters harmlessly.
    unsigned char* pkt = msg + sizeof(self);
    memset(pkt, 0x42, sizeof(msg) - sizeof(self));

    ULONGLONG deadline = GetTickCount64() + (ULONGLONG)seconds * 1000;
    LONG writes = 0;
    while (GetTickCount64() < deadline) {
        UINT32 peerId = (UINT32)(writes % PEER_SPACE);
        // control opcode goes to OvpnSocketControlPacketReceived, data to the peer lookup
        UCHAR op = control ? (UCHAR)(7 << OVPN_OPCODE_SHIFT)
                           : (UCHAR)(OVPN_OP_DATA_V2 << OVPN_OPCODE_SHIFT);
        UINT32 hdr = ((UINT32)op << 24) | peerId;
        pkt[0] = (unsigned char)(hdr >> 24);
        pkt[1] = (unsigned char)(hdr >> 16);
        pkt[2] = (unsigned char)(hdr >> 8);
        pkt[3] = (unsigned char)hdr;
        rw_dev(h, msg, (DWORD)sizeof(msg), true, NULL);
        if (++writes % 1000 == 0) {
            printf("  %ld writes, still alive\n", writes);
            fflush(stdout);
        }
    }

    InterlockedExchange(&g_stop, 1);
    if (peersThread != NULL) {
        WaitForSingleObject(peersThread, 30000);
        CloseHandle(peersThread);
    }
    if (readerThread != NULL) {
        WaitForSingleObject(readerThread, 30000);
        CloseHandle(readerThread);
    }

    printf("== %ld writes, no deadlock\n", writes);
    for (int id = 0; id < PEER_SPACE; id++) {
        OVPN_MP_DEL_PEER dp;
        dp.PeerId = id;
        call(h, OVPN_IOCTL_MP_DEL_PEER, &dp, sizeof(dp), NULL, 0);
    }
    return 0;
}

// Binds the transport socket and reports what the driver saw, so a packet sent from
// somewhere else can be checked for arrival. Used to ask whether Windows delivers a
// datagram whose source address belongs to the receiving machine: if tcpip drops it
// before WSK, no counter moves.
static int run_listen(HANDLE h, int seconds, USHORT port)
{
    OVPN_SET_MODE sm;
    sm.Mode = OVPN_MODE_MP;
    if (call(h, OVPN_IOCTL_SET_MODE, &sm, sizeof(sm), NULL, 0)) {
        fprintf(stderr, "SET_MODE(MP) refused\n");
        return 1;
    }
    OVPN_MP_START_VPN sv, svOut;
    memset(&sv, 0, sizeof(sv));
    fill_sockaddr((SOCKADDR_IN*)&sv.ListenAddress, INADDR_ANY, port);
    DWORD err = call(h, OVPN_IOCTL_MP_START_VPN, &sv, sizeof(sv), &svOut, sizeof(svOut));
    if (err) {
        fprintf(stderr, "MP_START_VPN on port %u refused: error %lu\n", port, err);
        return 1;
    }

    OVPN_STATS before, now;
    memset(&before, 0, sizeof(before));
    call(h, OVPN_IOCTL_GET_STATS, NULL, 0, &before, sizeof(before));
    printf("== listening on udp/%u for %ds\n", port, seconds);
    fflush(stdout);

    for (int i = 0; i < seconds; i++) {
        Sleep(1000);
        memset(&now, 0, sizeof(now));
        if (call(h, OVPN_IOCTL_GET_STATS, NULL, 0, &now, sizeof(now)))
            continue;
        LONG inData = now.LostInDataPackets - before.LostInDataPackets;
        LONG inCtrl = now.LostInControlPackets - before.LostInControlPackets;
        LONG rxData = now.ReceivedDataPackets - before.ReceivedDataPackets;
        LONG rxCtrl = now.ReceivedControlPackets - before.ReceivedControlPackets;
        if (inData || inCtrl || rxData || rxCtrl) {
            printf("  t+%02ds  lost-in data %ld ctrl %ld   received data %ld ctrl %ld\n",
                   i + 1, inData, inCtrl, rxData, rxCtrl);
            fflush(stdout);
        }
    }

    memset(&now, 0, sizeof(now));
    call(h, OVPN_IOCTL_GET_STATS, NULL, 0, &now, sizeof(now));
    printf("== totals: lost-in data %ld ctrl %ld, received data %ld ctrl %ld\n",
           now.LostInDataPackets - before.LostInDataPackets,
           now.LostInControlPackets - before.LostInControlPackets,
           now.ReceivedDataPackets - before.ReceivedDataPackets,
           now.ReceivedControlPackets - before.ReceivedControlPackets);
    return 0;
}

// Stage one of the float question: does the driver move a peer's transport address to
// the source address of a packet, even when that address is the machine's own? The peer
// gets a key we choose, so a packet crafted on another machine decrypts here, and the
// float decision runs on real, authenticated traffic rather than on garbage.
//
// The key is fixed and public on purpose - it is a probe, not a secret - and the sender
// has to use the same bytes. See tests/ioctl/float-probe.py.
#define PROBE_PEER_ID 1

static int run_floatprobe(HANDLE h, int seconds, USHORT port, ULONG peerAddr, USHORT peerPort)
{
    OVPN_SET_MODE sm;
    sm.Mode = OVPN_MODE_MP;
    if (call(h, OVPN_IOCTL_SET_MODE, &sm, sizeof(sm), NULL, 0)) {
        fprintf(stderr, "SET_MODE(MP) refused\n");
        return 1;
    }

    OVPN_MP_START_VPN sv, svOut;
    memset(&sv, 0, sizeof(sv));
    fill_sockaddr((SOCKADDR_IN*)&sv.ListenAddress, INADDR_ANY, port);
    DWORD err = call(h, OVPN_IOCTL_MP_START_VPN, &sv, sizeof(sv), &svOut, sizeof(svOut));
    if (err) {
        fprintf(stderr, "MP_START_VPN on port %u refused: error %lu\n", port, err);
        return 1;
    }

    OVPN_MP_NEW_PEER np;
    memset(&np, 0, sizeof(np));
    fill_sockaddr((SOCKADDR_IN*)&np.Local, INADDR_ANY, port);
    fill_sockaddr((SOCKADDR_IN*)&np.Remote, peerAddr, peerPort);
    np.VpnAddr4.S_un.S_addr = htonl(0x0A580002);
    np.PeerId = PROBE_PEER_ID;
    err = call(h, OVPN_IOCTL_MP_NEW_PEER, &np, sizeof(np), NULL, 0);
    if (err) {
        fprintf(stderr, "MP_NEW_PEER refused: error %lu\n", err);
        return 1;
    }

    OVPN_CRYPTO_DATA_V2 cd;
    memset(&cd, 0, sizeof(cd));
    cd.V1.PeerId = PROBE_PEER_ID;
    cd.V1.KeySlot = OVPN_KEY_SLOT_PRIMARY;
    cd.V1.CipherAlg = OVPN_CIPHER_ALG_AES_GCM;
    cd.V1.KeyId = 0;
    memset(cd.V1.Decrypt.Key, 0x11, 32);
    cd.V1.Decrypt.KeyLen = 32;
    memset(cd.V1.Decrypt.NonceTail, 0x22, 8);
    memset(cd.V1.Encrypt.Key, 0x33, 32);
    cd.V1.Encrypt.KeyLen = 32;
    memset(cd.V1.Encrypt.NonceTail, 0x44, 8);
    err = call(h, OVPN_IOCTL_NEW_KEY_V2, &cd, sizeof(cd), NULL, 0);
    if (err) {
        fprintf(stderr, "MP_NEW_KEY refused: error %lu\n", err);
        return 1;
    }

    printf("== peer %d at %lu.%lu.%lu.%lu:%u, AES-256-GCM key 0x11.., nonce tail 0x22..\n",
           PROBE_PEER_ID, (peerAddr >> 24) & 0xFF, (peerAddr >> 16) & 0xFF,
           (peerAddr >> 8) & 0xFF, peerAddr & 0xFF, peerPort);
    printf("== listening on udp/%u for %ds; send the probe now\n", port, seconds);
    fflush(stdout);

    OVPN_STATS before, now;
    memset(&before, 0, sizeof(before));
    call(h, OVPN_IOCTL_GET_STATS, NULL, 0, &before, sizeof(before));

    ULONGLONG deadline = GetTickCount64() + (ULONGLONG)seconds * 1000;
    LONG floats = 0, decrypted = 0;
    while (GetTickCount64() < deadline) {
        OVPN_NOTIFY_EVENT ev;
        memset(&ev, 0, sizeof(ev));
        if (call(h, OVPN_IOCTL_NOTIFY_EVENT, NULL, 0, &ev, sizeof(ev)) == 0) {
            if (ev.Cmd == OVPN_CMD_FLOAT_PEER) {
                SOCKADDR_IN* sa = (SOCKADDR_IN*)&ev.FloatAddress;
                ULONG a = ntohl(sa->sin_addr.s_addr);
                printf("  FLOAT peer %d -> %lu.%lu.%lu.%lu:%u\n", ev.PeerId,
                       (a >> 24) & 0xFF, (a >> 16) & 0xFF, (a >> 8) & 0xFF, a & 0xFF,
                       ntohs(sa->sin_port));
                floats++;
            } else {
                printf("  notify cmd %d peer %d\n", (int)ev.Cmd, ev.PeerId);
            }
            fflush(stdout);
        }

        memset(&now, 0, sizeof(now));
        if (call(h, OVPN_IOCTL_GET_STATS, NULL, 0, &now, sizeof(now)) == 0) {
            LONG rx = now.ReceivedDataPackets - before.ReceivedDataPackets;
            if (rx != decrypted) {
                printf("  %ld packet(s) decrypted (lost-in %ld)\n", rx,
                       now.LostInDataPackets - before.LostInDataPackets);
                decrypted = rx;
                fflush(stdout);
            }
        }
    }

    printf("== %ld decrypted, %ld float(s)%s\n", decrypted, floats,
           floats ? "" : " <- the driver kept the peer where it was");
    OVPN_MP_DEL_PEER dp;
    dp.PeerId = PROBE_PEER_ID;
    call(h, OVPN_IOCTL_MP_DEL_PEER, &dp, sizeof(dp), NULL, 0);
    return 0;
}

// The same cycle against the point-to-point surface, for releases that predate multipeer.
// They have no MP ioctls, and a P2P write carries no sockaddr prefix - the peer's own
// remote address is where everything goes. Point that at the driver's own listen port and
// two different threads can hold the lock shared across a send:
//
//   the userspace write, as everywhere else, and - in those releases only - the keepalive
//   ping, which holds device->SpinLock across OvpnSocketSend (1.3.3 timer.cpp:65..88).
//
// The ping is the interesting one. It runs as a timer DPC, so unlike the write it is not
// dispatched from the sequential queue and an ioctl can overlap it freely. NEW_KEY,
// SWAP_KEYS and SET_PEER each take the lock exclusive even when they go on to fail, so
// hammering them supplies thread B at whatever rate the machine allows.
static DWORD WINAPI thread_p2p_pressure(LPVOID p)
{
    ThreadArg* a = (ThreadArg*)p;
    while (!g_stop) {
        switch (trnd(&a->seed) % 4) {
        case 3: {
            // Re-create the peer, which swaps the transport socket underneath the
            // writer: the teardown path has to stop new senders and wait for the
            // ones inside a send before it closes the old socket.
            OVPN_NEW_PEER np;
            memset(&np, 0, sizeof(np));
            fill_sockaddr((SOCKADDR_IN*)&np.Local, INADDR_ANY, a->port);
            fill_sockaddr((SOCKADDR_IN*)&np.Remote, 0x7F000001, a->port);
            np.Proto = OVPN_PROTO_UDP;
            call(a->h, OVPN_IOCTL_NEW_PEER, &np, sizeof(np), NULL, 0);
            break;
        }
        case 0: {
            OVPN_SET_PEER sp;
            sp.KeepaliveInterval = 1;       /* keep the ping coming */
            sp.KeepaliveTimeout = 0;
            sp.MSS = (LONG)(1000 + trnd(&a->seed) % 400);
            call(a->h, OVPN_IOCTL_SET_PEER, &sp, sizeof(sp), NULL, 0);
            break;
        }
        case 1: {
            OVPN_CRYPTO_DATA cd;
            memset(&cd, 0, sizeof(cd));
            cd.CipherAlg = OVPN_CIPHER_ALG_AES_GCM;
            cd.KeySlot = OVPN_KEY_SLOT_PRIMARY;
            cd.Encrypt.KeyLen = 32;
            cd.Decrypt.KeyLen = 32;
            call(a->h, OVPN_IOCTL_NEW_KEY, &cd, sizeof(cd), NULL, 0);
            break;
        }
        default:
            call(a->h, OVPN_IOCTL_SWAP_KEYS, NULL, 0, NULL, 0);
            break;
        }
        InterlockedIncrement(&g_ops[a->slot]);
    }
    return 0;
}

static int run_p2pselfsend(HANDLE h, int seconds, USHORT port)
{
    OVPN_NEW_PEER np;
    memset(&np, 0, sizeof(np));
    fill_sockaddr((SOCKADDR_IN*)&np.Local, INADDR_ANY, port);
    fill_sockaddr((SOCKADDR_IN*)&np.Remote, 0x7F000001, port);   /* itself */
    np.Proto = OVPN_PROTO_UDP;
    DWORD err = call(h, OVPN_IOCTL_NEW_PEER, &np, sizeof(np), NULL, 0);
    if (err) {
        fprintf(stderr, "NEW_PEER refused: error %lu\n", err);
        return 1;
    }

    /* a usable key, or the keepalive ping is never encrypted and never sent */
    OVPN_CRYPTO_DATA cd;
    memset(&cd, 0, sizeof(cd));
    cd.CipherAlg = OVPN_CIPHER_ALG_AES_GCM;
    cd.KeySlot = OVPN_KEY_SLOT_PRIMARY;
    cd.Encrypt.KeyLen = 32;
    cd.Decrypt.KeyLen = 32;
    err = call(h, OVPN_IOCTL_NEW_KEY, &cd, sizeof(cd), NULL, 0);
    if (err) {
        fprintf(stderr, "NEW_KEY refused: error %lu\n", err);
    }
    call(h, OVPN_IOCTL_START_VPN, NULL, 0, NULL, 0);

    OVPN_SET_PEER sp;
    sp.KeepaliveInterval = 1;       /* ping itself once a second */
    sp.KeepaliveTimeout = 0;
    sp.MSS = 0;
    err = call(h, OVPN_IOCTL_SET_PEER, &sp, sizeof(sp), NULL, 0);
    if (err) {
        fprintf(stderr, "SET_PEER refused: error %lu\n", err);
    }

    printf("== p2p: peer remote is 127.0.0.1:%u, the driver's own listen port\n", port);
    printf("   keepalive 1s, so the driver pings itself while ioctls take the lock\n");
    printf("   an unfixed driver deadlocks here and the machine stops answering\n");
    fflush(stdout);

    ThreadArg pressure;
    pressure.h = h;
    pressure.seed = g_seed ? g_seed : 1;
    pressure.slot = 0;
    pressure.port = port;
    HANDLE pressureThread = CreateThread(NULL, 0, thread_p2p_pressure, &pressure, 0, NULL);

    /* writes too: in p2p the payload is the whole packet, no sockaddr prefix */
    unsigned char pkt[64];
    memset(pkt, 0x42, sizeof(pkt));
    pkt[0] = (unsigned char)(OVPN_OP_DATA_V2 << OVPN_OPCODE_SHIFT);
    pkt[1] = pkt[2] = pkt[3] = 0;

    ULONGLONG deadline = GetTickCount64() + (ULONGLONG)seconds * 1000;
    LONG writes = 0;
    ULONGLONG nextTick = GetTickCount64() + 5000;
    while (GetTickCount64() < deadline) {
        rw_dev(h, pkt, (DWORD)sizeof(pkt), true, NULL);
        writes++;
        if (GetTickCount64() >= nextTick) {
            printf("  alive: %ld writes, %ld ioctls\n", writes, g_ops[0]);
            fflush(stdout);
            nextTick += 5000;
        }
    }

    InterlockedExchange(&g_stop, 1);
    if (pressureThread != NULL) {
        WaitForSingleObject(pressureThread, 30000);
        CloseHandle(pressureThread);
    }
    printf("== %ld writes, %ld exclusive-taking ioctls, no deadlock\n", writes, g_ops[0]);
    call(h, OVPN_IOCTL_DEL_PEER, NULL, 0, NULL, 0);
    return 0;
}

static int run_churn(HANDLE h, int seconds, USHORT port, bool packets)
{
    OVPN_SET_MODE sm;
    sm.Mode = OVPN_MODE_MP;
    if (call(h, OVPN_IOCTL_SET_MODE, &sm, sizeof(sm), NULL, 0)) {
        fprintf(stderr, "SET_MODE(MP) refused; is something else holding the device?\n");
        return 1;
    }

    OVPN_MP_START_VPN sv;
    memset(&sv, 0, sizeof(sv));
    fill_sockaddr((SOCKADDR_IN*)&sv.ListenAddress, INADDR_ANY, port);
    // It hands the bound address back, so it wants an output buffer too: with port 0 the
    // caller learns which port the driver actually got.
    OVPN_MP_START_VPN svOut;
    DWORD err = call(h, OVPN_IOCTL_MP_START_VPN, &sv, sizeof(sv), &svOut, sizeof(svOut));
    if (err) {
        fprintf(stderr, "MP_START_VPN on port %u refused: error %lu\n", port, err);
        return 1;
    }
    bool tx = configure_adapter();
    printf("== churning for %ds, %d peer ids, listening on udp/%u%s\n", seconds, PEER_SPACE, port,
           tx ? "" : " (no adapter address: the transmit path will stay idle)");

    // The last two carry packets. Without them the ioctl threads have the driver to
    // themselves, which is how to tell a slow ioctl path apart from one that is simply
    // being starved by the data path.
    static const struct { LPTHREAD_START_ROUTINE fn; const char* name; bool packets; } kThreads[] = {
        { thread_peers,   "peers",   false },
        { thread_keys,    "keys",    false },
        { thread_routes,  "routes",  false },
        { thread_stats,   "stats",   false },
        { thread_notify,  "notify",  false },
        { thread_ctrl_rx, "ctrl-rx", false },
        { thread_ctrl_tx, "ctrl-tx", true  },
        { thread_traffic, "traffic", true  },
        { thread_tx,      "tx",      true  },
    };
    const int n = (int)(sizeof(kThreads) / sizeof(kThreads[0]));

    HANDLE th[12];
    ThreadArg args[12];
    int started = 0;
    for (int i = 0; i < n; i++) {
        if (kThreads[i].packets && !packets)
            continue;
        args[i].h = h;
        args[i].seed = g_seed + (unsigned)i * 2654435761u;
        args[i].slot = i;
        args[i].port = port;
        th[started++] = CreateThread(NULL, 0, kThreads[i].fn, &args[i], 0, NULL);
    }

    Sleep((DWORD)seconds * 1000);
    InterlockedExchange(&g_stop, 1);
    WaitForMultipleObjects(started, th, TRUE, 30000);
    for (int i = 0; i < started; i++)
        CloseHandle(th[i]);

    for (int i = 0; i < n; i++) {
        if (kThreads[i].packets && !packets)
            continue;
        printf("  %-8s %8ld ops\n", kThreads[i].name, g_ops[i]);
    }
    printf("  control      %8ld packets read, %ld writes accepted%s\n",
           g_ctrlRead, g_ctrlWritten,
           g_ctrlRead ? "" : " <- no control packet ever reached a read");
    printf("  expired      %8ld peers timed out by the driver%s\n", g_expired,
           g_expired ? "" : " <- the timer path was never reached");
    printf("  epoch keys   %8ld installed, %ld refused%s\n",
           g_epochKeysTaken, g_epochKeysRefused,
           g_epochKeysTaken ? "" : " <- the epoch path was never reached");
    unsigned pendedTotal = 0;
    for (size_t i = 0; i < kIoctlCount; i++) {
        LONG stuck = g_pended[pended_slot(kIoctls[i].code)];
        if (stuck == 0)
            continue;
        pendedTotal += (unsigned)stuck;
        printf("  %-15s %8ld calls pended past their deadline%s\n", kIoctls[i].name, stuck,
               kIoctls[i].blocking ? " (parks by design)" : " <- not meant to block");
    }
    printf("== %u calls pended past their deadline\n", pendedTotal);

    // Tear the peers down, so what is left at exit is the driver's own state rather than
    // ours: a leak then shows up when the driver unloads.
    for (int id = 0; id < PEER_SPACE; id++) {
        OVPN_MP_DEL_PEER dp;
        dp.PeerId = id;
        call(h, OVPN_IOCTL_MP_DEL_PEER, &dp, sizeof(dp), NULL, 0);
    }
    return 0;
}


static int run_mutate(HANDLE h, OVPN_MODE mode)
{
    Counters total = { 0, 0, 0, 0 };
    // Pin the mode first: the driver refuses ioctls belonging to the other personality,
    // so without this the results depend on whichever SET_MODE mutation last succeeded.
    OVPN_SET_MODE sm;
    sm.Mode = mode;
    DWORD merr = call(h, OVPN_IOCTL_SET_MODE, &sm, sizeof(sm), NULL, 0);
    printf("== mutating %zu ioctls in %s mode, seed %u%s\n", kIoctlCount,
           mode == OVPN_MODE_MP ? "MP" : "P2P", g_seed,
           merr ? " (SET_MODE refused; mode is whatever it already was)" : "");

    for (size_t i = 0; i < kIoctlCount; i++) {
        // leave the mode where it was pinned
        if (kIoctls[i].code == OVPN_IOCTL_SET_MODE)
            continue;
        Counters c = { 0, 0, 0, 0 };
        mutate_sizes(h, kIoctls[i], c);
        mutate_pointers(h, kIoctls[i], c);
        mutate_values(h, kIoctls[i], c);
        printf("  %-15s %4u calls, %4u refused, %4u accepted, %4u pended\n",
               kIoctls[i].name, c.calls, c.refused, c.accepted, c.pended);
        total.calls += c.calls;
        total.refused += c.refused;
        total.accepted += c.accepted;
    }

    printf("== %u calls, %u refused, %u accepted, %u pended\n",
           total.calls, total.refused, total.accepted, total.pended);
    return 0;
}

// Unknown control codes, which should be refused by the dispatch's default arm.
static int run_unknown(HANDLE h)
{
    unsigned char buf[256];
    memset(buf, 0x41, sizeof(buf));
    unsigned accepted = 0, calls = 0;

    for (DWORD fn = 0; fn < 64; fn++) {
        DWORD code = CTL_CODE(FILE_DEVICE_UNKNOWN, fn, METHOD_BUFFERED, FILE_ANY_ACCESS);
        bool known = false;
        for (size_t i = 0; i < kIoctlCount; i++)
            if (kIoctls[i].code == code) { known = true; break; }
        if (known)
            continue;
        DWORD err = call(h, code, buf, sizeof(buf), buf, sizeof(buf));
        calls++;
        if (!err) {
            accepted++;
            printf("  ! unknown function %lu accepted\n", fn);
        }
    }
    printf("== %u unknown codes, %u accepted\n", calls, accepted);
    return 0;
}

// A connect left in flight on purpose, to somewhere that will not answer. The process
// exits with it still pending, which is the state a device removal has to survive: the
// transport can call back into the driver minutes later, long after the image would
// otherwise have gone.
struct pending_ctx { HANDLE h; ULONG addr; USHORT port; DWORD err; volatile LONG returned; };

static DWORD WINAPI pending_worker(LPVOID arg)
{
    pending_ctx* c = (pending_ctx*)arg;

    OVPN_NEW_PEER np;
    memset(&np, 0, sizeof(np));
    fill_sockaddr((SOCKADDR_IN*)&np.Local, 0, 0);
    fill_sockaddr((SOCKADDR_IN*)&np.Remote, c->addr, c->port);
    np.Proto = OVPN_PROTO_TCP;

    // blocks until the transport gives up, which is the point: the process exits first
    c->err = call(c->h, OVPN_IOCTL_NEW_PEER, &np, sizeof(np), NULL, 0);
    InterlockedExchange(&c->returned, 1);
    return 0;
}

static int run_pendingconnect(HANDLE h, ULONG addr, USHORT port)
{
    if (addr == 0) {
        fprintf(stderr, "pendingconnect needs --peer a.b.c.d:port\n");
        return 2;
    }

    OVPN_SET_MODE sm;
    sm.Mode = OVPN_MODE_P2P;
    if (call(h, OVPN_IOCTL_SET_MODE, &sm, sizeof(sm), NULL, 0)) {
        fprintf(stderr, "SET_MODE(P2P) refused\n");
        return 1;
    }

    // static, because the thread outlives this frame - and the process, briefly
    static pending_ctx c;
    c.h = h;
    c.addr = addr;
    c.port = port;

    HANDLE t = CreateThread(NULL, 0, pending_worker, &c, 0, NULL);
    if (t == NULL) {
        fprintf(stderr, "CreateThread failed\n");
        return 1;
    }
    CloseHandle(t);

    // long enough for the connect to be WSK's problem rather than still on its way there
    Sleep(1500);

    // Still inside NEW_PEER is the whole point. One that has come back left nothing in
    // flight, so whatever is removed next has nothing to survive and proves nothing.
    if (InterlockedCompareExchange(&c.returned, 0, 0)) {
        fprintf(stderr, "NEW_PEER already returned (error %lu): no connect left in flight\n", c.err);
        return 1;
    }

    printf("== connect to %lu.%lu.%lu.%lu:%u left in flight\n",
           (addr >> 24) & 0xFF, (addr >> 16) & 0xFF, (addr >> 8) & 0xFF, addr & 0xFF, port);
    return 0;
}

// A multi-socket server on loopback: socket 0 on 127.0.0.1:port and socket 1 on
// [::1]:port+1, v6 only. Unlike the modes above this one asserts: each check prints ok
// or FAIL, and any FAIL fails the mode. Data packets are real ones, sealed with the key
// the run installs, so the float decision runs on authenticated traffic.
#define MS_PEER_ID 1

static int g_msFailed;

static void ms_check(bool ok, const char* what)
{
    printf("  %s %s\n", ok ? "ok  " : "FAIL", what);
    fflush(stdout);
    if (!ok)
        g_msFailed++;
}

static int ms_len(const SOCKADDR_INET* a)
{
    return a->si_family == AF_INET ? sizeof(a->Ipv4) : sizeof(a->Ipv6);
}

static USHORT ms_port(const SOCKADDR_INET* a)
{
    return ntohs(a->si_family == AF_INET ? a->Ipv4.sin_port : a->Ipv6.sin6_port);
}

static bool ms_same(const SOCKADDR_INET* a, const SOCKADDR_INET* b)
{
    if (a->si_family != b->si_family || ms_port(a) != ms_port(b))
        return false;
    if (a->si_family == AF_INET)
        return a->Ipv4.sin_addr.s_addr == b->Ipv4.sin_addr.s_addr;
    return !memcmp(&a->Ipv6.sin6_addr, &b->Ipv6.sin6_addr, sizeof(IN6_ADDR));
}

// an IPv4 address in host order, or 0 for anything else
static ULONG ms_ip4(const SOCKADDR_INET* a)
{
    return a->si_family == AF_INET ? ntohl(a->Ipv4.sin_addr.s_addr) : 0;
}

// Puts an address on the loopback interface, or takes it off. Windows takes any 127.x as a
// destination, but sends only from an address an interface has.
static DWORD ms_loopback_addr(ULONG ip, bool add)
{
    MIB_UNICASTIPADDRESS_ROW row;
    InitializeUnicastIpAddressEntry(&row);
    row.Address.Ipv4.sin_family = AF_INET;
    row.Address.Ipv4.sin_addr.s_addr = htonl(ip);
    DWORD err = GetBestInterfaceEx((SOCKADDR*)&row.Address.Ipv4, &row.InterfaceIndex);
    if (err)
        return err;
    if (!add)
        return DeleteUnicastIpAddressEntry(&row);
    row.OnLinkPrefixLength = 8;
    row.SkipAsSource = TRUE;
    err = CreateUnicastIpAddressEntry(&row);
    Sleep(200);
    return err;
}

static SOCKADDR_INET ms_loopback(int af, USHORT port)
{
    SOCKADDR_INET a;
    memset(&a, 0, sizeof(a));
    if (af == AF_INET) {
        a.Ipv4.sin_family = AF_INET;
        a.Ipv4.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        a.Ipv4.sin_port = htons(port);
    } else {
        a.Ipv6.sin6_family = AF_INET6;
        a.Ipv6.sin6_addr.s6_addr[15] = 1;
        a.Ipv6.sin6_port = htons(port);
    }
    return a;
}

// a client socket on loopback, and the address the driver will see it at
static SOCKET ms_client(int af, SOCKADDR_INET* self)
{
    SOCKET s = socket(af, SOCK_DGRAM, IPPROTO_UDP);
    if (s == INVALID_SOCKET)
        return s;
    SOCKADDR_INET a = ms_loopback(af, 0);
    int len = sizeof(*self);
    if (bind(s, (SOCKADDR*)&a, ms_len(&a)) || getsockname(s, (SOCKADDR*)self, &len)) {
        closesocket(s);
        return INVALID_SOCKET;
    }
    return s;
}

static int ms_recv(SOCKET s, char* buf, int cap, int timeoutMs, SOCKADDR_INET* from)
{
    fd_set fds;
    FD_ZERO(&fds);
    FD_SET(s, &fds);
    timeval tv = { timeoutMs / 1000, (timeoutMs % 1000) * 1000 };
    if (select(0, &fds, NULL, NULL, &tv) != 1)
        return -1;
    int len = sizeof(*from);
    return recvfrom(s, buf, cap, 0, (SOCKADDR*)from, &len);
}

static void ms_drain(SOCKET s)
{
    char buf[2048];
    SOCKADDR_INET from;
    while (ms_recv(s, buf, sizeof(buf), 0, &from) >= 0)
        ;
}

// a keepalive carrying this peer id, sent from the given server port; where from in *fromOut
static bool ms_wait_keepalive(SOCKET s, USHORT fromPort, int timeoutMs, ULONG wireId = MS_PEER_ID,
                              SOCKADDR_INET* fromOut = NULL)
{
    ULONGLONG deadline = GetTickCount64() + timeoutMs;
    while (GetTickCount64() < deadline) {
        char buf[2048];
        SOCKADDR_INET from;
        int n = ms_recv(s, buf, sizeof(buf), 250, &from);
        if (n < 8 + 16)
            continue;
        ULONG word = ntohl(*(ULONG*)buf);
        if ((word >> 24) >> OVPN_OPCODE_SHIFT == OVPN_OP_DATA_V2 &&
            (word & OVPN_PEER_ID_MASK) == wireId && ms_port(&from) == fromPort) {
            if (fromOut)
                *fromOut = from;
            return true;
        }
    }
    return false;
}

// the next notification, or false if none comes within one call's deadline
static bool ms_notify(HANDLE h, OVPN_NOTIFY_EVENT* ev)
{
    memset(ev, 0, sizeof(*ev));
    return call(h, OVPN_IOCTL_NOTIFY_EVENT, NULL, 0, ev, sizeof(*ev)) == 0;
}

static int ms_ctrl_read(HANDLE h, OVPN_MP_CONTROL_HDR_V3* hdr, UCHAR* payload, int cap)
{
    UCHAR buf[2048];
    DWORD got = 0;
    if (rw_dev(h, buf, sizeof(buf), false, &got) || got < sizeof(*hdr))
        return -1;
    memcpy(hdr, buf, sizeof(*hdr));
    int n = (int)(got - sizeof(*hdr));
    memcpy(payload, buf + sizeof(*hdr), n < cap ? n : cap);
    return n;
}

static DWORD ms_ctrl_write(HANDLE h, const SOCKADDR_INET* to, USHORT socketId, USHORT reserved,
                           const UCHAR* payload, int n, const SOCKADDR_INET* local = NULL)
{
    UCHAR buf[2048];
    OVPN_MP_CONTROL_HDR_V3 hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.Remote = *to;
    hdr.SocketId = socketId;
    hdr.Reserved = reserved;
    if (local)
        hdr.Local = *local;
    memcpy(buf, &hdr, sizeof(hdr));
    memcpy(buf + sizeof(hdr), payload, n);
    return rw_dev(h, buf, (DWORD)(sizeof(hdr) + n), true, NULL);
}

// A data packet carrying this peer id, sealed with the decrypt key the run installs. The
// layout is the driver's: [op/peer-id:4][packet id:4][tag:16][ciphertext], nonce = packet
// id + the key's nonce tail, the first 8 bytes authenticated.
static int ms_seal(BCRYPT_KEY_HANDLE key, ULONG pid, UCHAR* out, ULONG wireId, UCHAR* plain, ULONG len)
{
    ULONG hdr = htonl(((ULONG)(OVPN_OP_DATA_V2 << OVPN_OPCODE_SHIFT) << 24) | wireId);
    ULONG pidBe = htonl(pid);
    memcpy(out, &hdr, 4);
    memcpy(out + 4, &pidBe, 4);

    UCHAR nonce[12];
    memcpy(nonce, &pidBe, 4);
    memset(nonce + 4, 0x22, 8);

    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO info;
    BCRYPT_INIT_AUTH_MODE_INFO(info);
    info.pbNonce = nonce;
    info.cbNonce = sizeof(nonce);
    info.pbAuthData = out;
    info.cbAuthData = 8;
    info.pbTag = out + 8;
    info.cbTag = 16;
    ULONG done = 0;
    if (BCryptEncrypt(key, plain, len, &info, NULL, 0, out + 24, len, &done, 0) < 0)
        return -1;
    return 24 + (int)done;
}

// A keepalive is never injected into the tunnel, so delivering one needs no adapter.
static int ms_data_packet(BCRYPT_KEY_HANDLE key, ULONG pid, UCHAR* out, ULONG wireId = MS_PEER_ID)
{
    UCHAR ping[] = { 0x2a, 0x18, 0x7b, 0xf3, 0x64, 0x1e, 0xb4, 0xcb,
                     0x07, 0xed, 0x2d, 0x0a, 0x98, 0x1f, 0xc7, 0x48 };
    return ms_seal(key, pid, out, wireId, ping, sizeof(ping));
}

// A UDP packet from an address on the internet to the peer's tunnel address, which the
// source check lets in only if an iroute covers 8.8.8.8 or 2001:4860::8888.
static int ms_internet_packet(BCRYPT_KEY_HANDLE key, ULONG pid, UCHAR* out, ULONG wireId, bool v6)
{
    UCHAR ip[48];
    memset(ip, 0, sizeof(ip));
    ULONG len;
    if (!v6) {
        len = 20 + 8;
        ip[0] = 0x45;
        ip[3] = (UCHAR)len;
        ip[8] = 64;
        ip[9] = IPPROTO_UDP;
        ip[12] = 8; ip[13] = 8; ip[14] = 8; ip[15] = 8;
        ip[16] = 10; ip[17] = 88; ip[18] = 0; ip[19] = 5;
        ip[25] = 8;
    } else {
        len = 40 + 8;
        ip[0] = 0x60;
        ip[5] = 8;
        ip[6] = IPPROTO_UDP;
        ip[7] = 64;
        ip[8] = 0x20; ip[9] = 0x01; ip[10] = 0x48; ip[11] = 0x60; ip[22] = 0x88; ip[23] = 0x88;
        ip[24] = 0xfd; ip[39] = 5;
        ip[45] = 8;
    }
    return ms_seal(key, pid, out, wireId, ip, len);
}

static bool ms_peer_stats(HANDLE h, int peerId, OVPN_PEER_STATS* out)
{
    OVPN_GET_PEER_STATS in = { peerId };
    memset(out, 0, sizeof(*out));
    return call(h, OVPN_IOCTL_GET_PEER_STATS, &in, sizeof(in), out, sizeof(*out)) == 0;
}

// what has passed the source check for this peer
static LONG64 ms_vpn_rx(HANDLE h, int peerId)
{
    OVPN_PEER_STATS s;
    return ms_peer_stats(h, peerId, &s) ? s.VpnRxBytes : -1;
}

// what has reached this peer from the link
static LONG64 ms_link_rx(HANDLE h, int peerId)
{
    OVPN_PEER_STATS s;
    return ms_peer_stats(h, peerId, &s) ? s.LinkRxBytes : -1;
}

static int run_multisocket(HANDLE h, USHORT port)
{
    g_msFailed = 0;
    printf("== multisocket: socket 0 on 127.0.0.1:%u, socket 1 on [::1]:%u\n", port, port + 1);

    OVPN_SET_MODE sm;
    sm.Mode = OVPN_MODE_MP;
    if (call(h, OVPN_IOCTL_SET_MODE, &sm, sizeof(sm), NULL, 0)) {
        fprintf(stderr, "SET_MODE(MP) refused\n");
        return 1;
    }

    BCRYPT_ALG_HANDLE alg = NULL;
    BCRYPT_KEY_HANDLE key = NULL;
    UCHAR keyBytes[32];
    memset(keyBytes, 0x11, sizeof(keyBytes));
    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_AES_ALGORITHM, NULL, 0) < 0 ||
        BCryptSetProperty(alg, BCRYPT_CHAINING_MODE, (PUCHAR)BCRYPT_CHAIN_MODE_GCM,
                          sizeof(BCRYPT_CHAIN_MODE_GCM), 0) < 0 ||
        BCryptGenerateSymmetricKey(alg, &key, NULL, 0, keyBytes, sizeof(keyBytes), 0) < 0) {
        fprintf(stderr, "cannot set up AES-GCM\n");
        return 1;
    }

    // --- sockets
    SOCKADDR_INET srv4 = ms_loopback(AF_INET, port), srv6 = ms_loopback(AF_INET6, (USHORT)(port + 1));
    OVPN_MP_START_VPN_V3 sv, out;
    memset(&sv, 0, sizeof(sv));
    memcpy(&sv.ListenAddress, &srv4.Ipv4, sizeof(srv4.Ipv4));
    sv.Proto = OVPN_PROTO_UDP;
    out.SocketId = -1;
    DWORD err = call(h, OVPN_IOCTL_MP_START_VPN_V3, &sv, sizeof(sv), &out, sizeof(out));
    ms_check(!err && out.SocketId == 0, "first MP_START_VPN_V3 (127.0.0.1) gets socket id 0");
    if (err)
        return 1;

    memset(&sv, 0, sizeof(sv));
    memcpy(&sv.ListenAddress, &srv6.Ipv6, sizeof(srv6.Ipv6));
    sv.IPv6Only = 1;
    sv.Proto = OVPN_PROTO_UDP;
    out.SocketId = -1;
    err = call(h, OVPN_IOCTL_MP_START_VPN_V3, &sv, sizeof(sv), &out, sizeof(out));
    ms_check(!err && out.SocketId == 1, "second MP_START_VPN_V3 ([::1], v6 only) gets socket id 1");
    if (err)
        return 1;

    OVPN_MP_START_VPN v1, v1Out;
    memset(&v1, 0, sizeof(v1));
    fill_sockaddr((SOCKADDR_IN*)&v1.ListenAddress, INADDR_LOOPBACK, (USHORT)(port + 2));
    ms_check(call(h, OVPN_IOCTL_MP_START_VPN, &v1, sizeof(v1), &v1Out, sizeof(v1Out)) != 0,
             "MP_START_VPN is refused once MP_START_VPN_V3 started the session");

    memset(&sv, 0, sizeof(sv));
    fill_sockaddr((SOCKADDR_IN*)&sv.ListenAddress, INADDR_LOOPBACK, 0);
    sv.Proto = OVPN_PROTO_TCP;
    ms_check(call(h, OVPN_IOCTL_MP_START_VPN_V3, &sv, sizeof(sv), &out, sizeof(out)) != 0,
             "MP_START_VPN_V3 with TCP is refused");

    SOCKADDR_INET a4, a6, a6b;
    SOCKET c4 = ms_client(AF_INET, &a4), c6 = ms_client(AF_INET6, &a6), c6b = ms_client(AF_INET6, &a6b);
    if (c4 == INVALID_SOCKET || c6 == INVALID_SOCKET || c6b == INVALID_SOCKET) {
        fprintf(stderr, "cannot open the client sockets\n");
        return 1;
    }

    // --- control channel
    UCHAR ctrl[64], payload[2048];
    char buf[2048];
    OVPN_MP_CONTROL_HDR_V3 hdr;
    SOCKADDR_INET from;
    memset(ctrl, 0xC5, sizeof(ctrl));
    ctrl[0] = 7 << OVPN_OPCODE_SHIFT;   // P_CONTROL_HARD_RESET_CLIENT_V2

    sendto(c4, (char*)ctrl, sizeof(ctrl), 0, (SOCKADDR*)&srv4, ms_len(&srv4));
    int n = ms_ctrl_read(h, &hdr, payload, sizeof(payload));
    ms_check(n == sizeof(ctrl) && hdr.SocketId == 0 && hdr.Reserved == 0 && ms_same(&hdr.Remote, &a4) &&
             !memcmp(payload, ctrl, sizeof(ctrl)),
             "control packet sent to socket 0 is read with socket id 0 and its sender");

    ctrl[1] = 1;
    sendto(c6, (char*)ctrl, sizeof(ctrl), 0, (SOCKADDR*)&srv6, ms_len(&srv6));
    n = ms_ctrl_read(h, &hdr, payload, sizeof(payload));
    ms_check(n == sizeof(ctrl) && hdr.SocketId == 1 && hdr.Reserved == 0 && ms_same(&hdr.Remote, &a6) &&
             !memcmp(payload, ctrl, sizeof(ctrl)),
             "control packet sent to socket 1 is read with socket id 1 and its sender");

    ctrl[1] = 2;
    err = ms_ctrl_write(h, &a4, 0, 0, ctrl, sizeof(ctrl));
    n = ms_recv(c4, buf, sizeof(buf), 2000, &from);
    ms_check(!err && n == sizeof(ctrl) && ms_port(&from) == port && !memcmp(buf, ctrl, sizeof(ctrl)),
             "control write naming socket 0 is sent from socket 0");

    ctrl[1] = 3;
    err = ms_ctrl_write(h, &a6, 1, 0, ctrl, sizeof(ctrl));
    n = ms_recv(c6, buf, sizeof(buf), 2000, &from);
    ms_check(!err && n == sizeof(ctrl) && ms_port(&from) == port + 1 && !memcmp(buf, ctrl, sizeof(ctrl)),
             "control write naming socket 1 is sent from socket 1");

    ms_check(ms_ctrl_write(h, &a4, 5, 0, ctrl, sizeof(ctrl)) != 0,
             "control write naming a socket id with no socket is refused");
    ms_check(ms_ctrl_write(h, &a4, 0, 1, ctrl, sizeof(ctrl)) != 0,
             "control write with Reserved set is refused");

    // --- a peer on socket 1
    OVPN_MP_NEW_PEER_V3 np;
    memset(&np, 0, sizeof(np));
    np.V1.Local.Addr6.sin6_family = AF_INET6;
    np.V1.Remote.Addr6 = a6.Ipv6;
    np.V1.VpnAddr4.S_un.S_addr = htonl(0x0A580002);
    np.V1.PeerId = MS_PEER_ID;
    np.RxId = np.TxId = MS_PEER_ID;
    np.SocketId = 5;
    ms_check(call(h, OVPN_IOCTL_MP_NEW_PEER_V3, &np, sizeof(np), NULL, 0) != 0,
             "MP_NEW_PEER_V3 naming a socket id with no socket is refused");
    np.SocketId = 1;
    err = call(h, OVPN_IOCTL_MP_NEW_PEER_V3, &np, sizeof(np), NULL, 0);
    ms_check(!err, "MP_NEW_PEER_V3 binds peer 1 to socket 1");
    if (err)
        return 1;

    OVPN_CRYPTO_DATA_V2 cd;
    memset(&cd, 0, sizeof(cd));
    cd.V1.PeerId = MS_PEER_ID;
    cd.V1.KeySlot = OVPN_KEY_SLOT_PRIMARY;
    cd.V1.CipherAlg = OVPN_CIPHER_ALG_AES_GCM;
    memcpy(cd.V1.Decrypt.Key, keyBytes, sizeof(keyBytes));
    cd.V1.Decrypt.KeyLen = 32;
    memset(cd.V1.Decrypt.NonceTail, 0x22, 8);
    memset(cd.V1.Encrypt.Key, 0x33, 32);
    cd.V1.Encrypt.KeyLen = 32;
    memset(cd.V1.Encrypt.NonceTail, 0x44, 8);
    OVPN_MP_SET_PEER sp = { MS_PEER_ID, 1, 4, -1 };     // ping every 1s, expire after 4s
    if (call(h, OVPN_IOCTL_NEW_KEY_V2, &cd, sizeof(cd), NULL, 0) ||
        call(h, OVPN_IOCTL_MP_SET_PEER, &sp, sizeof(sp), NULL, 0)) {
        fprintf(stderr, "NEW_KEY_V2 or MP_SET_PEER refused\n");
        return 1;
    }

    ms_check(ms_wait_keepalive(c6, (USHORT)(port + 1), 3000), "keepalives reach peer 1 from socket 1");

    // --- float within socket 1: from another port
    UCHAR pkt[64];
    ULONG pid = 1;
    n = ms_data_packet(key, pid++, pkt);
    sendto(c6b, (char*)pkt, n, 0, (SOCKADDR*)&srv6, ms_len(&srv6));
    bool floated = false;
    OVPN_NOTIFY_EVENT ev;
    for (int i = 0; i < 3 && !floated; i++) {
        if (ms_notify(h, &ev) && ev.Cmd == OVPN_CMD_FLOAT_PEER && ev.PeerId == MS_PEER_ID)
            floated = ms_same((SOCKADDR_INET*)&ev.FloatAddress, &a6b);
    }
    ms_check(floated, "data from a new port on socket 1 floats peer 1 there");
    ms_drain(c6b);
    ms_check(ms_wait_keepalive(c6b, (USHORT)(port + 1), 3000), "keepalives follow it, still from socket 1");

    // --- peer ids are the socket's: data carrying peer 1's on socket 0 is for no one
    LONG64 linkRx1 = ms_link_rx(h, MS_PEER_ID);
    for (int i = 0; i < 4; i++) {
        n = ms_data_packet(key, pid++, pkt);
        sendto(c4, (char*)pkt, n, 0, (SOCKADDR*)&srv4, ms_len(&srv4));
    }
    Sleep(300);
    ms_check(linkRx1 >= 0 && ms_link_rx(h, MS_PEER_ID) == linkRx1, "data carrying peer 1's id on socket 0 does not reach it");
    ms_check(ms_recv(c4, buf, sizeof(buf), 0, &from) < 0, "nothing is sent back to the socket 0 sender");

    // and with nothing reaching it, it expires where it is
    bool expired = false, floated1 = false;
    for (int i = 0; i < 6 && !expired; i++) {
        if (!ms_notify(h, &ev) || ev.PeerId != MS_PEER_ID)
            continue;
        floated1 |= ev.Cmd == OVPN_CMD_FLOAT_PEER;
        expired = ev.Cmd == OVPN_CMD_DEL_PEER && ev.DelPeerReason == OVPN_DEL_PEER_REASON_EXPIRED;
    }
    ms_check(expired && !floated1, "with nothing reaching it, peer 1 expires without floating");

    // --- peer ids on the wire apart from the handle: peer 4 receives 0x10 and sends 0x20
    np.V1.PeerId = 4;
    np.SocketId = 0;
    memset(&np.V1.Local, 0, sizeof(np.V1.Local));
    memset(&np.V1.Remote, 0, sizeof(np.V1.Remote));
    np.V1.Local.Addr4.sin_family = AF_INET;
    np.V1.Remote.Addr4 = a4.Ipv4;
    np.V1.VpnAddr4.S_un.S_addr = htonl(0x0A580005);
    np.RxId = 0x1000000;
    np.TxId = 0x20;
    ms_check(call(h, OVPN_IOCTL_MP_NEW_PEER_V3, &np, sizeof(np), NULL, 0) != 0,
             "MP_NEW_PEER_V3 with an RxId over 24 bits is refused");
    np.RxId = 0x10;
    np.TxId = -1;
    ms_check(call(h, OVPN_IOCTL_MP_NEW_PEER_V3, &np, sizeof(np), NULL, 0) != 0,
             "MP_NEW_PEER_V3 with a negative TxId is refused");
    np.TxId = 0x20;
    err = call(h, OVPN_IOCTL_MP_NEW_PEER_V3, &np, sizeof(np), NULL, 0);
    ms_check(!err, "MP_NEW_PEER_V3 adds peer 4 with RxId 0x10 and TxId 0x20");

    np.V1.PeerId = 5;
    np.V1.Remote.Addr4.sin_port = htons(1);
    np.V1.VpnAddr4.S_un.S_addr = htonl(0x0A580006);
    ms_check(call(h, OVPN_IOCTL_MP_NEW_PEER_V3, &np, sizeof(np), NULL, 0) != 0,
             "another peer with RxId 0x10 is refused");

    cd.V1.PeerId = 4;
    OVPN_MP_SET_PEER sp4 = { 4, 1, 10, -1 };
    if (err || call(h, OVPN_IOCTL_NEW_KEY_V2, &cd, sizeof(cd), NULL, 0) ||
        call(h, OVPN_IOCTL_MP_SET_PEER, &sp4, sizeof(sp4), NULL, 0)) {
        fprintf(stderr, "peer 4 setup refused\n");
        return 1;
    }
    ms_drain(c4);
    ms_check(ms_wait_keepalive(c4, port, 3000, 0x20), "peer 4's keepalives carry its TxId 0x20");

    // a float shows which peer a packet reached: from a new port, by handle then by RxId
    SOCKADDR_INET a4b;
    SOCKET c4b = ms_client(AF_INET, &a4b);
    pid = 1;
    n = ms_data_packet(key, pid++, pkt, 4);
    sendto(c4b, (char*)pkt, n, 0, (SOCKADDR*)&srv4, ms_len(&srv4));
    bool wrongFloat = false;
    while (ms_notify(h, &ev))
        wrongFloat |= ev.Cmd == OVPN_CMD_FLOAT_PEER;
    ms_check(!wrongFloat, "data carrying peer 4's handle reaches no peer");
    n = ms_data_packet(key, pid++, pkt, 0x10);
    sendto(c4b, (char*)pkt, n, 0, (SOCKADDR*)&srv4, ms_len(&srv4));
    floated = false;
    for (int i = 0; i < 3 && !floated; i++) {
        if (ms_notify(h, &ev) && ev.Cmd == OVPN_CMD_FLOAT_PEER && ev.PeerId == 4)
            floated = ms_same((SOCKADDR_INET*)&ev.FloatAddress, &a4b);
    }
    ms_check(floated, "data carrying RxId 0x10 reaches peer 4, notified by its handle");

    // --- a default route through peer 4: what lets traffic from the internet in
    auto passes = [&](bool v6) {
        LONG64 before = ms_vpn_rx(h, 4);
        int len = ms_internet_packet(key, pid++, pkt, 0x10, v6);
        sendto(c4b, (char*)pkt, len, 0, (SOCKADDR*)&srv4, ms_len(&srv4));
        Sleep(300);
        LONG64 after = ms_vpn_rx(h, 4);
        return before >= 0 && after > before;
    };
    OVPN_MP_IROUTE ir;
    memset(&ir, 0, sizeof(ir));
    ir.PeerId = 4;
    ms_check(!passes(false), "without an iroute, a packet from 8.8.8.8 is dropped");
    ms_check(!call(h, OVPN_IOCTL_MP_ADD_IROUTE, &ir, sizeof(ir), NULL, 0) && passes(false),
             "with iroute 0.0.0.0/0, a packet from 8.8.8.8 is let in");
    ir.IPv6 = 1;
    ms_check(!passes(true), "without an IPv6 iroute, a packet from 2001:4860::8888 is dropped");
    ms_check(!call(h, OVPN_IOCTL_MP_ADD_IROUTE, &ir, sizeof(ir), NULL, 0) && passes(true),
             "with iroute ::/0, a packet from 2001:4860::8888 is let in");
    ir.IPv6 = 0;
    ms_check(!call(h, OVPN_IOCTL_MP_DEL_IROUTE, &ir, sizeof(ir), NULL, 0) && !passes(false),
             "once iroute 0.0.0.0/0 is deleted, a packet from 8.8.8.8 is dropped again");
    closesocket(c4b);

    OVPN_MP_DEL_PEER dp = { 4 };
    err = call(h, OVPN_IOCTL_MP_DEL_PEER, &dp, sizeof(dp), NULL, 0);
    ms_check(!err && call(h, OVPN_IOCTL_MP_NEW_PEER_V3, &np, sizeof(np), NULL, 0) == 0,
             "once peer 4 is deleted, RxId 0x10 can be used again");

    // --- leave a peer on each socket for the stop to tear down
    np.V1.PeerId = 2;
    np.RxId = np.TxId = 2;
    np.SocketId = 0;
    memset(&np.V1.Local, 0, sizeof(np.V1.Local));
    memset(&np.V1.Remote, 0, sizeof(np.V1.Remote));
    np.V1.Local.Addr4.sin_family = AF_INET;
    np.V1.Remote.Addr4 = a4.Ipv4;
    np.V1.VpnAddr4.S_un.S_addr = htonl(0x0A580003);
    DWORD err2 = call(h, OVPN_IOCTL_MP_NEW_PEER_V3, &np, sizeof(np), NULL, 0);
    np.V1.PeerId = 3;
    np.RxId = np.TxId = 3;
    np.SocketId = 1;
    memset(&np.V1.Local, 0, sizeof(np.V1.Local));
    memset(&np.V1.Remote, 0, sizeof(np.V1.Remote));
    np.V1.Local.Addr6.sin6_family = AF_INET6;
    np.V1.Remote.Addr6 = a6.Ipv6;
    np.V1.VpnAddr4.S_un.S_addr = htonl(0x0A580004);
    DWORD err3 = call(h, OVPN_IOCTL_MP_NEW_PEER_V3, &np, sizeof(np), NULL, 0);
    ms_check(!err2 && !err3, "peers 2 and 3 added on sockets 0 and 1");

    // --- the socket limit
    bool added = true;
    SOCKADDR_IN bound2 = {};
    SOCKADDR_IN6 bound3 = {};
    for (int id = 2; id < OVPN_MP_MAX_SOCKETS; id++) {
        memset(&sv, 0, sizeof(sv));
        sv.Proto = OVPN_PROTO_UDP;
        if (id == 3)
            sv.ListenAddress.Addr6.sin6_family = AF_INET6;   // [::]:0, dual-stack
        else
            fill_sockaddr((SOCKADDR_IN*)&sv.ListenAddress, INADDR_LOOPBACK, 0);
        memset(&out, 0, sizeof(out));
        out.SocketId = -1;
        if (call(h, OVPN_IOCTL_MP_START_VPN_V3, &sv, sizeof(sv), &out, sizeof(out)) || out.SocketId != id)
            added = false;
        if (id == 2)
            bound2 = out.ListenAddress.Addr4;
        if (id == 3)
            bound3 = out.ListenAddress.Addr6;
    }
    ms_check(added, "sockets 2 to OVPN_MP_MAX_SOCKETS-1 are added, with ids in order");

    // socket 2 asked for port 0: the port it got is returned, and it is the socket's
    ms_check(bound2.sin_family == AF_INET && bound2.sin_addr.s_addr == htonl(INADDR_LOOPBACK) && bound2.sin_port != 0,
             "MP_START_VPN_V3 for port 0 returns the address bound, with its port");
    ctrl[1] = 4;
    sendto(c4, (char*)ctrl, sizeof(ctrl), 0, (SOCKADDR*)&bound2, sizeof(bound2));
    n = ms_ctrl_read(h, &hdr, payload, sizeof(payload));
    ms_check(n == sizeof(ctrl) && hdr.SocketId == 2 && ms_same(&hdr.Remote, &a4),
             "a control packet sent to that port is read with socket id 2");

    // --- socket 3 is [::] and takes IPv4, which the caller may address as plain AF_INET
    SOCKADDR_INET srv3 = ms_loopback(AF_INET, ntohs(bound3.sin6_port));
    SOCKADDR_INET a4m;
    memset(&a4m, 0, sizeof(a4m));
    a4m.Ipv6.sin6_family = AF_INET6;
    a4m.Ipv6.sin6_port = a4.Ipv4.sin_port;
    a4m.Ipv6.sin6_addr.s6_addr[10] = a4m.Ipv6.sin6_addr.s6_addr[11] = 0xff;
    memcpy(&a4m.Ipv6.sin6_addr.s6_addr[12], &a4.Ipv4.sin_addr, 4);
    ctrl[1] = 5;
    sendto(c4, (char*)ctrl, sizeof(ctrl), 0, (SOCKADDR*)&srv3, ms_len(&srv3));
    n = ms_ctrl_read(h, &hdr, payload, sizeof(payload));
    ms_check(n == sizeof(ctrl) && hdr.SocketId == 3 && ms_same(&hdr.Remote, &a4m),
             "an IPv4 control packet on dual-stack socket 3 is read from ::ffff:127.0.0.1");
    ms_drain(c4);
    ctrl[1] = 6;
    err = ms_ctrl_write(h, &a4, 3, 0, ctrl, sizeof(ctrl));
    n = ms_recv(c4, buf, sizeof(buf), 2000, &from);
    ms_check(!err && n == sizeof(ctrl) && ms_port(&from) == ntohs(bound3.sin6_port) && buf[1] == 6,
             "a control write to plain AF_INET 127.0.0.1 is sent from socket 3");

    np.V1.PeerId = 6;
    np.RxId = np.TxId = 6;
    np.SocketId = 3;
    memset(&np.V1.Local, 0, sizeof(np.V1.Local));
    memset(&np.V1.Remote, 0, sizeof(np.V1.Remote));
    np.V1.Local.Addr4.sin_family = AF_INET;
    np.V1.Remote.Addr4 = a4.Ipv4;
    np.V1.VpnAddr4.S_un.S_addr = htonl(0x0A580007);
    cd.V1.PeerId = 6;
    OVPN_MP_SET_PEER sp6 = { 6, 1, 10, -1 };
    err = call(h, OVPN_IOCTL_MP_NEW_PEER_V3, &np, sizeof(np), NULL, 0);
    if (!err)
        err = call(h, OVPN_IOCTL_NEW_KEY_V2, &cd, sizeof(cd), NULL, 0);
    if (!err)
        err = call(h, OVPN_IOCTL_MP_SET_PEER, &sp6, sizeof(sp6), NULL, 0);
    ms_check(!err && ms_wait_keepalive(c4, ntohs(bound3.sin6_port), 3000, 6),
             "peer 6 on socket 3 with plain AF_INET remote 127.0.0.1 gets keepalives");
    LONG64 linkRx = ms_link_rx(h, 6);
    pid = 1;
    n = ms_data_packet(key, pid++, pkt, 6);
    sendto(c4, (char*)pkt, n, 0, (SOCKADDR*)&srv3, ms_len(&srv3));
    bool floated6 = false;
    while (ms_notify(h, &ev))
        floated6 |= ev.Cmd == OVPN_CMD_FLOAT_PEER && ev.PeerId == 6;
    ms_check(!floated6 && linkRx >= 0 && ms_link_rx(h, 6) > linkRx,
             "its data, arriving from ::ffff:127.0.0.1, reaches it without floating it");

    // --- remote addresses and peer ids are the socket's: peer 2's, on socket 0, are free on 2
    np.V1.PeerId = 7;
    np.RxId = np.TxId = 7;
    np.SocketId = 0;
    np.V1.VpnAddr4.S_un.S_addr = htonl(0x0A580008);
    ms_check(call(h, OVPN_IOCTL_MP_NEW_PEER_V3, &np, sizeof(np), NULL, 0) == ERROR_OBJECT_ALREADY_EXISTS,
             "a peer on socket 0 with peer 2's remote address is refused as already existing");
    np.RxId = np.TxId = 2;
    np.SocketId = 2;
    ms_check(call(h, OVPN_IOCTL_MP_NEW_PEER_V3, &np, sizeof(np), NULL, 0) == 0,
             "peer 7 on socket 2, with peer 2's remote address and RxId 2, is added");

    // which of the two a packet carrying RxId 2 reaches is its socket's
    auto reaches = [&](SOCKADDR* to, int toLen, int peerId) {
        LONG64 before2 = ms_link_rx(h, 2), before7 = ms_link_rx(h, 7);
        int len = ms_data_packet(key, pid++, pkt, 2);
        sendto(c4, (char*)pkt, len, 0, to, toLen);
        Sleep(300);
        LONG64 got2 = ms_link_rx(h, 2) - before2, got7 = ms_link_rx(h, 7) - before7;
        return before2 >= 0 && before7 >= 0 && (peerId == 2 ? (got2 > 0 && got7 == 0) : (got7 > 0 && got2 == 0));
    };
    ms_check(reaches((SOCKADDR*)&srv4, ms_len(&srv4), 2), "RxId 2 on socket 0 reaches peer 2 only");
    ms_check(reaches((SOCKADDR*)&bound2, sizeof(bound2), 7), "RxId 2 on socket 2 reaches peer 7 only");

    ms_check(call(h, OVPN_IOCTL_MP_START_VPN_V3, &sv, sizeof(sv), &out, sizeof(out)) != 0,
             "one socket more than OVPN_MP_MAX_SOCKETS is refused");

    // --- closing a socket: not while a peer is on it, and its id comes back
    auto stop = [&](int id) {
        OVPN_MP_STOP_SOCKET_V3 st = { id };
        return call(h, OVPN_IOCTL_MP_STOP_SOCKET_V3, &st, sizeof(st), NULL, 0);
    };
    auto start = [&](USHORT port4) {
        memset(&sv, 0, sizeof(sv));
        fill_sockaddr((SOCKADDR_IN*)&sv.ListenAddress, INADDR_LOOPBACK, port4);
        sv.Proto = OVPN_PROTO_UDP;
        memset(&out, 0, sizeof(out));
        out.SocketId = -1;
        return call(h, OVPN_IOCTL_MP_START_VPN_V3, &sv, sizeof(sv), &out, sizeof(out)) ? -1 : out.SocketId;
    };
    ms_check(stop(2) == ERROR_BUSY, "MP_STOP_SOCKET_V3 on socket 2 is refused as busy while peer 7 is on it");
    OVPN_MP_DEL_PEER dp7 = { 7 };
    err = call(h, OVPN_IOCTL_MP_DEL_PEER, &dp7, sizeof(dp7), NULL, 0);

    // a control packet socket 2 received and nobody read yet goes with it
    ctrl[1] = 7;
    sendto(c4, (char*)ctrl, sizeof(ctrl), 0, (SOCKADDR*)&bound2, sizeof(bound2));
    Sleep(200);
    ms_check(!err && stop(2) == 0, "once peer 7 is deleted, socket 2 is stopped");
    ms_check(stop(2) == ERROR_INVALID_PARAMETER && stop(OVPN_MP_MAX_SOCKETS) == ERROR_INVALID_PARAMETER,
             "stopping it again, or an id out of range, is refused");
    ms_check(ms_ctrl_write(h, &a4, 2, 0, ctrl, sizeof(ctrl)) != 0, "a control write naming socket 2 is refused");
    ctrl[1] = 8;
    sendto(c4, (char*)ctrl, sizeof(ctrl), 0, (SOCKADDR*)&srv4, ms_len(&srv4));
    n = ms_ctrl_read(h, &hdr, payload, sizeof(payload));
    ms_check(n == sizeof(ctrl) && hdr.SocketId == 0 && payload[1] == 8,
             "the next read is socket 0's packet: the one queued from socket 2 was dropped");

    SOCKET probe = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    ms_check(probe != INVALID_SOCKET && bind(probe, (SOCKADDR*)&bound2, sizeof(bound2)) == 0,
             "its port is free once MP_STOP_SOCKET_V3 returns");
    closesocket(probe);

    // the only free id is 2, so it is reused; then with 2 and 4 free and the search past 2, 4 comes first
    int reused = start(ntohs(bound2.sin_port));
    ms_check(reused == 2, "MP_START_VPN_V3 reuses id 2, bound to its old port");
    ctrl[1] = 9;
    sendto(c4, (char*)ctrl, sizeof(ctrl), 0, (SOCKADDR*)&bound2, sizeof(bound2));
    n = ms_ctrl_read(h, &hdr, payload, sizeof(payload));
    ms_check(n == sizeof(ctrl) && hdr.SocketId == 2 && payload[1] == 9, "the new socket 2 reads its own packets");
    ms_check(stop(4) == 0 && stop(2) == 0, "sockets 4 and 2 are stopped");
    ms_check(start(0) == 4, "the next id is 4, after the last one handed out, not the lowest free");

    // a START that fails gives its id straight back
    ms_check(start(port) == -1, "MP_START_VPN_V3 on socket 0's port fails");
    ms_check(start(0) == 2, "and id 2, which it took for that attempt, is the next one handed out");

    // --- replies leave from the address the peer sent to
    memset(&sv, 0, sizeof(sv));
    fill_sockaddr((SOCKADDR_IN*)&sv.ListenAddress, INADDR_ANY, 0);
    sv.Proto = OVPN_PROTO_UDP;
    memset(&out, 0, sizeof(out));
    out.SocketId = -1;
    err = stop(2);
    if (!err)
        err = call(h, OVPN_IOCTL_MP_START_VPN_V3, &sv, sizeof(sv), &out, sizeof(out));
    USHORT anyPort = ntohs(out.ListenAddress.Addr4.sin_port);
    ms_check(!err && out.SocketId == 2, "socket 2 is restarted on 0.0.0.0");

    // a peer on it, and one on dual-stack socket 3; data to 127.0.0.x moves where they hear from
    DWORD lbErr = ms_loopback_addr(0x7F000002, true);
    ms_check(!lbErr || lbErr == ERROR_OBJECT_ALREADY_EXISTS, "127.0.0.2 is put on the loopback interface");
    auto addPeer = [&](int id, const SOCKADDR_INET* a, int sock, ULONG local) {
        np.V1.PeerId = id;
        np.RxId = np.TxId = id;
        np.SocketId = sock;
        memset(&np.V1.Local, 0, sizeof(np.V1.Local));
        memset(&np.V1.Remote, 0, sizeof(np.V1.Remote));
        np.V1.Local.Addr4.sin_family = AF_INET;
        np.V1.Local.Addr4.sin_addr.s_addr = htonl(local);
        np.V1.Remote.Addr4 = a->Ipv4;
        np.V1.VpnAddr4.S_un.S_addr = htonl(0x0A580010 + id);
        cd.V1.PeerId = id;
        OVPN_MP_SET_PEER spl = { id, 1, 10, -1 };
        DWORD e = call(h, OVPN_IOCTL_MP_NEW_PEER_V3, &np, sizeof(np), NULL, 0);
        if (!e)
            e = call(h, OVPN_IOCTL_NEW_KEY_V2, &cd, sizeof(cd), NULL, 0);
        if (!e)
            e = call(h, OVPN_IOCTL_MP_SET_PEER, &spl, sizeof(spl), NULL, 0);
        return e;
    };
    SOCKADDR_INET a8, a9, k;
    SOCKET c8 = ms_client(AF_INET, &a8), c9 = ms_client(AF_INET, &a9);
    struct { int id; SOCKET s; SOCKADDR_INET* a; int sock; USHORT port; } lp[] = {
        { 8, c8, &a8, 2, anyPort },
        { 9, c9, &a9, 3, ntohs(bound3.sin6_port) },
    };
    for (auto& p : lp) {
        err = addPeer(p.id, p.a, p.sock, INADDR_ANY);
        char what[128];
        sprintf_s(what, "peer %d on socket %d gets keepalives from 127.0.0.1 before it sends anything", p.id, p.sock);
        ms_check(!err && ms_wait_keepalive(p.s, p.port, 3000, p.id, &k) && ms_ip4(&k) == 0x7F000001, what);

        pid = 1;
        ULONG dst[] = { 0x7F000002, 0x7F000001 };
        for (ULONG d : dst) {
            SOCKADDR_INET to = ms_loopback(AF_INET, p.port);
            to.Ipv4.sin_addr.s_addr = htonl(d);
            n = ms_data_packet(key, pid++, pkt, p.id);
            sendto(p.s, (char*)pkt, n, 0, (SOCKADDR*)&to, ms_len(&to));
            Sleep(200);
            ms_drain(p.s);
            sprintf_s(what, "after data to 127.0.0.%lu its keepalives come from there", d & 0xFF);
            ms_check(ms_wait_keepalive(p.s, p.port, 3000, p.id, &k) && ms_ip4(&k) == d, what);
        }
    }
    closesocket(c8);
    closesocket(c9);

    // a local address named in MP_NEW_PEER_V3 is used from the start; one the host
    // does not have is given up, and the OS picks
    SOCKADDR_INET a10, a11;
    SOCKET c10 = ms_client(AF_INET, &a10), c11 = ms_client(AF_INET, &a11);
    ms_check(!addPeer(10, &a10, 2, 0x7F000002) && ms_wait_keepalive(c10, anyPort, 3000, 10, &k) &&
             ms_ip4(&k) == 0x7F000002, "peer 10, added with local 127.0.0.2, gets keepalives from there at once");
    ms_check(!addPeer(11, &a11, 2, 0x7F000003) && ms_wait_keepalive(c11, anyPort, 4000, 11, &k) &&
             ms_ip4(&k) == 0x7F000001, "peer 11, added with local 127.0.0.3, which the host lacks, gets them from 127.0.0.1");
    closesocket(c10);
    closesocket(c11);

    // the control header carries the address a packet came to, and the one to send from
    struct { const char* what; USHORT sockId; SOCKADDR_INET to; ULONG expect; } rd[] = {
        { "on 0.0.0.0 socket 2, sent to 127.0.0.2", 2, ms_loopback(AF_INET, anyPort), 0x7F000002 },
        { "on dual-stack socket 3, sent to 127.0.0.2", 3, ms_loopback(AF_INET, ntohs(bound3.sin6_port)), 0x7F000002 },
        { "on 127.0.0.1 socket 0", 0, srv4, 0x7F000001 },
    };
    for (auto& r : rd) {
        if (r.expect != 0x7F000001)
            r.to.Ipv4.sin_addr.s_addr = htonl(r.expect);
        ctrl[1] = 10;
        sendto(c4, (char*)ctrl, sizeof(ctrl), 0, (SOCKADDR*)&r.to, ms_len(&r.to));
        n = ms_ctrl_read(h, &hdr, payload, sizeof(payload));
        char what[128];
        sprintf_s(what, "a control packet %s is read with Local %lu.0.0.%lu", r.what, r.expect >> 24, r.expect & 0xFF);
        ms_check(n == sizeof(ctrl) && hdr.SocketId == r.sockId && ms_ip4(&hdr.Local) == r.expect, what);
    }
    ctrl[1] = 11;
    sendto(c6, (char*)ctrl, sizeof(ctrl), 0, (SOCKADDR*)&srv6, ms_len(&srv6));
    n = ms_ctrl_read(h, &hdr, payload, sizeof(payload));
    ms_check(n == sizeof(ctrl) && hdr.SocketId == 1 && hdr.Local.si_family == AF_INET6 &&
             !memcmp(&hdr.Local.Ipv6.sin6_addr, &srv6.Ipv6.sin6_addr, sizeof(IN6_ADDR)),
             "a control packet on [::1] socket 1 is read with Local ::1");

    SOCKADDR_INET from2 = ms_loopback(AF_INET, 0);
    from2.Ipv4.sin_addr.s_addr = htonl(0x7F000002);
    // c4 also hears peer 6's keepalives: wait for the control packet itself
    auto recvCtrl = [&](UCHAR tag) {
        ULONGLONG deadline = GetTickCount64() + 2000;
        while (GetTickCount64() < deadline) {
            int got = ms_recv(c4, buf, sizeof(buf), 250, &from);
            if (got == sizeof(ctrl) && (UCHAR)buf[1] == tag)
                return true;
        }
        return false;
    };
    ctrl[1] = 12;
    err = ms_ctrl_write(h, &a4, 2, 0, ctrl, sizeof(ctrl), &from2);
    ms_check(!err && recvCtrl(12) && ms_ip4(&from) == 0x7F000002 && ms_port(&from) == anyPort,
             "a control write with Local 127.0.0.2 is sent from there");
    ctrl[1] = 13;
    err = ms_ctrl_write(h, &a4, 2, 0, ctrl, sizeof(ctrl));
    ms_check(!err && recvCtrl(13) && ms_ip4(&from) == 0x7F000001,
             "one with no Local is sent from the OS's choice, 127.0.0.1");
    SOCKADDR_INET bad;
    memset(&bad, 0, sizeof(bad));
    bad.si_family = AF_UNIX;
    ms_check(ms_ctrl_write(h, &a4, 2, 0, ctrl, sizeof(ctrl), &bad) != 0, "one with a Local of another family is refused");
    if (!lbErr)
        ms_loopback_addr(0x7F000002, false);

    closesocket(c4);
    closesocket(c6);
    closesocket(c6b);
    BCryptDestroyKey(key);
    BCryptCloseAlgorithmProvider(alg, 0);

    // closing the handle stops the session with peers on both sockets
    printf("== %d check(s) failed\n", g_msFailed);
    return g_msFailed ? 1 : 0;
}

// --- packet mode
//
// The adapter in OVPN_MODE_PKT, with 10.199.77.1/24 on it so the real stack answers. A UDP
// socket's sends to 10.199.77.2 must come up on reads; an ICMP echo written from .2 to .1 must
// come back as the stack's reply. Reads are overlapped with an hEvent each, PKT_READS deep,
// and waited on in issue order, as udco does.
#define PKT_READS 7
#define OVPN_PKT_WRITE_MAX_TEST (256 * 1024)    // pktmode.h's cap
#define PKT_LOCAL 0x0AC74D01    // 10.199.77.1, the adapter's
#define PKT_PEER  0x0AC74D02    // 10.199.77.2, the far side userspace plays

static int g_pktFailed;

static void pkt_check(bool ok, const char* what)
{
    printf("  %s %s\n", ok ? "ok  " : "FAIL", what);
    fflush(stdout);
    if (!ok)
        g_pktFailed++;
}

struct PktReader {
    HANDLE h;
    OVERLAPPED ov[PKT_READS];
    std::vector<UCHAR> buf[PKT_READS];
    int next;   // the read to wait on next, in issue order
};

static DWORD pkt_issue(PktReader* r, int i, DWORD size = 64 * 1024)
{
    r->buf[i].assign(size, 0);
    ResetEvent(r->ov[i].hEvent);
    HANDLE ev = r->ov[i].hEvent;
    memset(&r->ov[i], 0, sizeof(r->ov[i]));
    r->ov[i].hEvent = ev;
    DWORD got;
    if (ReadFile(r->h, r->buf[i].data(), size, &got, &r->ov[i]))
        return 0;
    return GetLastError() == ERROR_IO_PENDING ? 0 : GetLastError();
}

static void pkt_reader_start(PktReader* r, HANDLE h)
{
    r->h = h;
    r->next = 0;
    for (int i = 0; i < PKT_READS; i++) {
        memset(&r->ov[i], 0, sizeof(r->ov[i]));
        r->ov[i].hEvent = CreateEvent(NULL, TRUE, FALSE, NULL);
        pkt_issue(r, i);
    }
}

// Every packet the next read in issue order returns, or false at the deadline. The read is
// issued again.
static bool pkt_next(PktReader* r, DWORD ms, std::vector<std::vector<UCHAR>>* pkts, DWORD* err = NULL)
{
    int i = r->next;
    if (WaitForSingleObject(r->ov[i].hEvent, ms) != WAIT_OBJECT_0)
        return false;
    DWORD got = 0;
    DWORD e = GetOverlappedResult(r->h, &r->ov[i], &got, FALSE) ? 0 : GetLastError();
    if (err)
        *err = e;
    for (DWORD off = 0; e == 0 && off < got; ) {
        const UCHAR* p = &r->buf[i][off];
        DWORD len = 0;
        if ((p[0] >> 4) == 4 && got - off >= 20)
            len = (p[2] << 8) | p[3];
        else if ((p[0] >> 4) == 6 && got - off >= 40)
            len = 40 + ((p[4] << 8) | p[5]);
        if (len < 20 || len > got - off || OVPN_PKT_RECORD_SIZE(len) > got - off) {
            printf("  bad packet at %lu of %lu: first byte %02x, IP length %lu\n", off, got, p[0], len);
            g_pktFailed++;
            break;
        }
        pkts->emplace_back(p, p + len);
        off += (DWORD)OVPN_PKT_RECORD_SIZE(len);
    }
    pkt_issue(r, i);
    r->next = (i + 1) % PKT_READS;
    return true;
}

// Reads until `want` says it has had enough or `ms` passes with nothing; what was seen.
template <class F>
static void pkt_collect(PktReader* r, DWORD ms, F want)
{
    for (;;) {
        std::vector<std::vector<UCHAR>> pkts;
        if (!pkt_next(r, ms, &pkts))
            return;
        for (auto& p : pkts)
            if (!want(p))
                return;
    }
}

static void pkt_reader_cancel(PktReader* r)
{
    for (int i = 0; i < PKT_READS; i++) {
        CancelIoEx(r->h, &r->ov[i]);
        DWORD got;
        GetOverlappedResult(r->h, &r->ov[i], &got, TRUE);
    }
}

static USHORT pkt_csum(const UCHAR* p, size_t len, ULONG sum = 0)
{
    for (size_t i = 0; i + 1 < len; i += 2)
        sum += (p[i] << 8) | p[i + 1];
    if (len & 1)
        sum += p[len - 1] << 8;
    while (sum >> 16)
        sum = (sum & 0xFFFF) + (sum >> 16);
    return (USHORT)~sum;
}

// An ICMP echo request from the far side to the adapter, appended padded to 4 bytes.
static void pkt_echo(std::vector<UCHAR>* out, USHORT seq, size_t payload = 32)
{
    size_t len = 20 + 8 + payload;
    size_t at = out->size();
    out->resize(at + OVPN_PKT_RECORD_SIZE(len), 0);
    UCHAR* ip = out->data() + at;
    ip[0] = 0x45; ip[2] = (UCHAR)(len >> 8); ip[3] = (UCHAR)len; ip[8] = 64; ip[9] = 1;
    *(ULONG*)(ip + 12) = htonl(PKT_PEER);
    *(ULONG*)(ip + 16) = htonl(PKT_LOCAL);
    USHORT c = pkt_csum(ip, 20);
    ip[10] = (UCHAR)(c >> 8); ip[11] = (UCHAR)c;
    UCHAR* icmp = ip + 20;
    icmp[0] = 8; icmp[4] = 0x77; icmp[5] = 0x01; icmp[6] = (UCHAR)(seq >> 8); icmp[7] = (UCHAR)seq;
    for (size_t i = 0; i < payload; i++)
        icmp[8 + i] = (UCHAR)i;
    c = pkt_csum(icmp, 8 + payload);
    icmp[2] = (UCHAR)(c >> 8); icmp[3] = (UCHAR)c;
}

// the seq of an echo reply to one of ours, else -1
static int pkt_reply_seq(const std::vector<UCHAR>& p)
{
    if (p.size() < 28 || (p[0] >> 4) != 4 || p[9] != 1)
        return -1;
    size_t ihl = (p[0] & 15) * 4;
    if (p.size() < ihl + 8 || ntohl(*(ULONG*)&p[16]) != PKT_PEER || p[ihl] != 0 || p[ihl + 4] != 0x77 || p[ihl + 5] != 0x01)
        return -1;
    return (p[ihl + 6] << 8) | p[ihl + 7];
}

// the seq a UDP datagram of ours to the far side carries, else -1
static int pkt_udp_seq(const std::vector<UCHAR>& p, USHORT port)
{
    if (p.size() < 32 || (p[0] >> 4) != 4 || p[9] != 17)
        return -1;
    size_t ihl = (p[0] & 15) * 4;
    if (p.size() < ihl + 12 || ntohl(*(ULONG*)&p[16]) != PKT_PEER || ntohs(*(USHORT*)&p[ihl + 2]) != port)
        return -1;
    return (int)ntohl(*(ULONG*)&p[ihl + 8]);
}

static DWORD pkt_write(HANDLE h, const void* buf, DWORD len)
{
    DWORD done = 0;
    DWORD err = rw_dev(h, (void*)buf, len, true, &done);
    // a write that took the packets reports all of them written
    return (err == 0 && done != len) ? ERROR_GEN_FAILURE : err;
}

// the dco adapters not up, by interface index
static std::vector<NET_IFINDEX> pkt_dco_down()
{
    std::vector<NET_IFINDEX> r;
    PMIB_IF_TABLE2 t;
    if (GetIfTable2(&t) != NO_ERROR)
        return r;
    for (ULONG i = 0; i < t->NumEntries; i++)
        // the adapter itself, not the filter interfaces stacked on it, which share its description
        if (!t->Table[i].InterfaceAndOperStatusFlags.FilterInterface &&
            wcsstr(t->Table[i].Description, L"OpenVPN Data Channel Offload") &&
            t->Table[i].MediaConnectState != MediaConnectStateConnected)
            r.push_back(t->Table[i].InterfaceIndex);
    FreeMibTable(t);
    return r;
}

static NET_IFINDEX pkt_find_up(const std::vector<NET_IFINDEX>& wereDown)
{
    for (int tries = 0; tries < 50; tries++) {
        for (NET_IFINDEX idx : wereDown) {
            MIB_IF_ROW2 row = {};
            row.InterfaceIndex = idx;
            if (GetIfEntry2(&row) == NO_ERROR && row.MediaConnectState == MediaConnectStateConnected)
                return idx;
        }
        Sleep(100);
    }
    return 0;
}

static DWORD pkt_addr(NET_IFINDEX idx, bool add)
{
    MIB_UNICASTIPADDRESS_ROW row;
    InitializeUnicastIpAddressEntry(&row);
    row.InterfaceIndex = idx;
    row.Address.Ipv4.sin_family = AF_INET;
    row.Address.Ipv4.sin_addr.s_addr = htonl(PKT_LOCAL);
    row.OnLinkPrefixLength = 24;
    if (!add)
        return DeleteUnicastIpAddressEntry(&row);
    DWORD err = CreateUnicastIpAddressEntry(&row);
    for (int tries = 0; err == NO_ERROR && tries < 50; tries++) {
        if (GetUnicastIpAddressEntry(&row) == NO_ERROR && row.DadState == IpDadStatePreferred)
            break;
        Sleep(100);
    }
    return err;
}

static void pkt_udp_send(SOCKET s, USHORT port, int from, int count)
{
    SOCKADDR_IN to = {};
    to.sin_family = AF_INET;
    to.sin_port = htons(port);
    to.sin_addr.s_addr = htonl(PKT_PEER);
    for (int i = from; i < from + count; i++) {
        ULONG seq = htonl((ULONG)i);
        char msg[64] = {};
        memcpy(msg, &seq, sizeof(seq));
        sendto(s, msg, sizeof(msg), 0, (SOCKADDR*)&to, sizeof(to));
    }
}

// The child half of the "engine dies" check: reads parked on the inherited handle, then killed.
static int run_packet_child(HANDLE h)
{
    PktReader r;
    pkt_reader_start(&r, h);
    printf("child: %d reads parked\n", PKT_READS);
    fflush(stdout);
    Sleep(INFINITE);
    return 0;
}

static int run_packet(HANDLE* ph, USHORT port)
{
    HANDLE h = *ph;
    g_pktFailed = 0;
    printf("== packet: 10.199.77.1/24 on the adapter, userspace plays 10.199.77.2\n");

    std::vector<NET_IFINDEX> wereDown = pkt_dco_down();

    OVPN_SET_MODE sm;
    sm.Mode = OVPN_MODE_PKT;
    if (call(h, OVPN_IOCTL_SET_MODE, &sm, sizeof(sm), NULL, 0)) {
        fprintf(stderr, "SET_MODE(PKT) refused\n");
        return 1;
    }
    pkt_check(true, "SET_MODE(PKT)");
    {
        DWORD e = call(h, OVPN_IOCTL_SET_MODE, &sm, sizeof(sm), NULL, 0);
        char what[96];
        sprintf_s(what, "a second SET_MODE is ERROR_ALREADY_INITIALIZED (got %lu)", e);
        pkt_check(e == ERROR_ALREADY_INITIALIZED, what);
    }

    OVPN_MP_START_VPN_V3 sv = {};
    sv.ListenAddress.Addr4.sin_family = AF_INET;
    sv.Proto = OVPN_PROTO_UDP;
    pkt_check(call(h, OVPN_IOCTL_MP_START_VPN_V3, &sv, sizeof(sv), &sv, sizeof(sv)) != 0, "MP_START_VPN_V3 refused");
    OVPN_STATS st;
    pkt_check(call(h, OVPN_IOCTL_GET_STATS, NULL, 0, &st, sizeof(st)) == 0, "GET_STATS works");

    {
        OVPN_NOTIFY_EVENT ev;
        DWORD e = call(h, OVPN_IOCTL_NOTIFY_EVENT, NULL, 0, &ev, sizeof(ev));
        pkt_check(e != 0 && e != CALL_PENDED, "NOTIFY_EVENT refused");
    }

    {
        std::vector<UCHAR> small(OVPN_PKT_RECORD_SIZE(OVPN_DCO_MTU_MAX) - 1);
        pkt_check(rw_dev(h, small.data(), (DWORD)small.size(), false, NULL) == ERROR_INSUFFICIENT_BUFFER,
                  "a read smaller than one full packet is ERROR_INSUFFICIENT_BUFFER");
    }

    NET_IFINDEX idx = pkt_find_up(wereDown);
    pkt_check(idx != 0, "the adapter went up");
    if (idx == 0)
        return 1;
    DWORD aerr = pkt_addr(idx, true);
    {
        char what[96];
        sprintf_s(what, "10.199.77.1/24 on the adapter (if %lu, error %lu)", idx, aerr);
        pkt_check(aerr == NO_ERROR || aerr == ERROR_OBJECT_ALREADY_EXISTS, what);
    }

    SOCKET s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    PktReader r;
    pkt_reader_start(&r, h);

    // --- Windows -> reads, in order
    {
        const int n = 200;
        pkt_udp_send(s, port, 0, n);
        int seen = 0, last = -1;
        bool ordered = true;
        pkt_collect(&r, 1000, [&](const std::vector<UCHAR>& p) {
            int seq = pkt_udp_seq(p, port);
            if (seq >= 0) {
                ordered = ordered && seq == last + 1;
                last = seq;
                seen++;
            }
            return seen < n;
        });
        printf("  (%d/%d datagrams)\n", seen, n);
        pkt_check(seen == n, "every UDP datagram sent to the adapter came up on a read");
        pkt_check(ordered, "in order across reads waited on in issue order");
    }

    // --- writes -> Windows, which answers
    {
        std::vector<UCHAR> w;
        pkt_echo(&w, 1);
        pkt_check(pkt_write(h, w.data(), (DWORD)w.size()) == 0, "one echo request written");
        bool replied = false;
        pkt_collect(&r, 1000, [&](const std::vector<UCHAR>& p) { replied = pkt_reply_seq(p) == 1; return !replied; });
        pkt_check(replied, "the stack's echo reply came up on a read");

        w.clear();
        for (USHORT i = 100; i < 140; i++)
            pkt_echo(&w, i, 1 + (i % 7));     // odd lengths: padding between packets
        pkt_check(pkt_write(h, w.data(), (DWORD)w.size()) == 0, "40 echo requests in one write");
        int got = 0;
        pkt_collect(&r, 1000, [&](const std::vector<UCHAR>& p) { if (pkt_reply_seq(p) >= 100) got++; return got < 40; });
        printf("  (%d/40 replies)\n", got);
        pkt_check(got == 40, "every one answered");

        // the last packet's padding may be left off
        w.clear();
        pkt_echo(&w, 2, 1);
        pkt_check(pkt_write(h, w.data(), (DWORD)(20 + 8 + 1)) == 0, "an unpadded last packet");
        replied = false;
        pkt_collect(&r, 1000, [&](const std::vector<UCHAR>& p) { replied = pkt_reply_seq(p) == 2; return !replied; });
        pkt_check(replied, "and it was answered");
    }

    // --- hostile writes: refused whole, nothing of them sent
    {
        struct Bad { const char* what; void (*mangle)(std::vector<UCHAR>*); };
        static const Bad bads[] = {
            { "IP version 5", [](std::vector<UCHAR>* w) { (*w)[0] = 0x55; } },
            { "IPv4 length 19", [](std::vector<UCHAR>* w) { (*w)[2] = 0; (*w)[3] = 19; } },
            { "IPv4 length past the end", [](std::vector<UCHAR>* w) { size_t n = w->size() + 4; (*w)[2] = (UCHAR)(n >> 8); (*w)[3] = (UCHAR)n; } },
            { "IPv4 length 1501", [](std::vector<UCHAR>* w) { w->resize(1504, 0); (*w)[2] = 0x05; (*w)[3] = 0xDD;   /* 1501 */ } },
            { "IPv6 shorter than its header", [](std::vector<UCHAR>* w) { (*w)[0] = 0x60; w->resize(36); } },
            { "IPv6 length past the end", [](std::vector<UCHAR>* w) { w->resize(64, 0); (*w)[0] = 0x60; (*w)[4] = 0; (*w)[5] = 25; } },
            { "trailing bytes that are no packet", [](std::vector<UCHAR>* w) { w->resize(w->size() + 4, 0); } },
        };
        for (const Bad& b : bads) {
            std::vector<UCHAR> w;
            pkt_echo(&w, 9);
            b.mangle(&w);
            DWORD e = pkt_write(h, w.data(), (DWORD)w.size());
            char what[128];
            sprintf_s(what, "%s: ERROR_INVALID_PARAMETER (got %lu)", b.what, e);
            // the trailing case leaves a good first packet, so it is refused the same way
            pkt_check(e == ERROR_INVALID_PARAMETER, what);
        }

        std::vector<UCHAR> big(OVPN_PKT_WRITE_MAX_TEST + 4, 0);
        pkt_check(pkt_write(h, big.data(), (DWORD)big.size()) != 0, "a write over 256 KB refused");

        // a good packet then a bad one: the good one must not go either
        std::vector<UCHAR> w;
        pkt_echo(&w, 3);
        size_t first = w.size();
        pkt_echo(&w, 4);
        w[first] = 0x55;
        pkt_check(pkt_write(h, w.data(), (DWORD)w.size()) == ERROR_INVALID_PARAMETER, "good + bad packet refused");
        bool leaked = false;
        pkt_collect(&r, 700, [&](const std::vector<UCHAR>& p) { int q = pkt_reply_seq(p); leaked = leaked || q == 3 || q == 4 || q == 9; return true; });
        pkt_check(!leaked, "nothing from a refused write reached Windows");
    }

    // --- held packets are capped
    {
        pkt_reader_cancel(&r);
        OVPN_STATS before = {}, after = {};
        call(h, OVPN_IOCTL_GET_STATS, NULL, 0, &before, sizeof(before));
        const int n = 3000;
        pkt_udp_send(s, port, 100000, n);
        Sleep(300);
        call(h, OVPN_IOCTL_GET_STATS, NULL, 0, &after, sizeof(after));
        for (int i = 0; i < PKT_READS; i++)
            pkt_issue(&r, i);
        r.next = 0;
        int held = 0;
        pkt_collect(&r, 700, [&](const std::vector<UCHAR>& p) { if (pkt_udp_seq(p, port) >= 100000) held++; return true; });
        printf("  (%d held, LostOutDataPackets +%d)\n", held, after.LostOutDataPackets - before.LostOutDataPackets);
        pkt_check(held > 0 && held <= 1024, "with no read waiting, at most 1024 held");
        LONG lost = after.LostOutDataPackets - before.LostOutDataPackets;
        pkt_check(held < 1024 || lost > 0, "and once full, the rest counted in LostOutDataPackets");
    }

    // --- a cancelled read
    {
        pkt_reader_cancel(&r);
        OVERLAPPED ov = {};
        ov.hEvent = CreateEvent(NULL, TRUE, FALSE, NULL);
        std::vector<UCHAR> b(4096);
        DWORD got;
        ReadFile(h, b.data(), (DWORD)b.size(), &got, &ov);
        // drain whatever Windows sends unasked, so this read is the one that parks
        DWORD e = 0;
        for (int i = 0; i < 20; i++) {
            if (WaitForSingleObject(ov.hEvent, 200) != WAIT_OBJECT_0)
                break;
            GetOverlappedResult(h, &ov, &got, FALSE);
            ResetEvent(ov.hEvent);
            ReadFile(h, b.data(), (DWORD)b.size(), &got, &ov);
        }
        CancelIoEx(h, &ov);
        e = GetOverlappedResult(h, &ov, &got, TRUE) ? 0 : GetLastError();
        pkt_check(e == ERROR_OPERATION_ABORTED, "a cancelled read is ERROR_OPERATION_ABORTED");
        CloseHandle(ov.hEvent);
        for (int i = 0; i < PKT_READS; i++)
            pkt_issue(&r, i);
        r.next = 0;
    }

    // --- the engine dies with reads parked; the handle lives on in us
    {
        HANDLE inh;
        DuplicateHandle(GetCurrentProcess(), h, GetCurrentProcess(), &inh, 0, TRUE, DUPLICATE_SAME_ACCESS);
        char exe[MAX_PATH], cmd[MAX_PATH + 64];
        GetModuleFileNameA(NULL, exe, sizeof(exe));
        sprintf_s(cmd, "\"%s\" --mode packet-child --handle %llu", exe, (unsigned long long)(ULONG_PTR)inh);
        STARTUPINFOA si = { sizeof(si) };
        PROCESS_INFORMATION pi = {};
        BOOL started = CreateProcessA(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi);
        CloseHandle(inh);
        pkt_check(started != FALSE, "child engine started with the inherited handle");
        if (started) {
            Sleep(1000);
            TerminateProcess(pi.hProcess, 9);
            WaitForSingleObject(pi.hProcess, 5000);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
            pkt_check(true, "child killed with its reads parked");
        }
        pkt_udp_send(s, port, 200000, 10);
        int seen = 0;
        pkt_collect(&r, 1000, [&](const std::vector<UCHAR>& p) { if (pkt_udp_seq(p, port) >= 200000) seen++; return seen < 10; });
        pkt_check(seen == 10, "our reads still get packets afterwards");
    }

    closesocket(s);
    pkt_addr(idx, false);

    // --- closing with reads parked completes them
    {
        CloseHandle(h);
        *ph = INVALID_HANDLE_VALUE;
        int aborted = 0;
        for (int i = 0; i < PKT_READS; i++) {
            if (WaitForSingleObject(r.ov[i].hEvent, 3000) == WAIT_OBJECT_0)
                aborted++;
        }
        pkt_check(aborted == PKT_READS, "closing the handle completes every parked read");
    }

    printf("== packet: %s (%d failed)\n", g_pktFailed ? "FAIL" : "ok", g_pktFailed);
    return g_pktFailed ? 1 : 0;
}

int main(int argc, char** argv)
{
    const char* mode = "mutate";
    int seconds = 30;
    int port = 11199;
    bool packets = true;
    ULONG peerAddr = 0x7F000001;    // floatprobe's peer, overridden with --peer
    USHORT peerPort = 40000;
    ULONG_PTR childHandle = 0;  // packet-child's inherited device handle
    g_seed = (unsigned)GetTickCount();

    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--mode") && i + 1 < argc) mode = argv[++i];
        else if (!strcmp(argv[i], "--seed") && i + 1 < argc) g_seed = (unsigned)strtoul(argv[++i], NULL, 10);
        else if (!strcmp(argv[i], "--seconds") && i + 1 < argc) seconds = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--handle") && i + 1 < argc) childHandle = (ULONG_PTR)_strtoui64(argv[++i], NULL, 10);
        else if (!strcmp(argv[i], "--port") && i + 1 < argc) port = atoi(argv[++i]);
        // --no-churn is the same switch seen from selfsend: no peer thread, so nothing
        // ever asks for the lock exclusive
        else if (!strcmp(argv[i], "--no-packets") || !strcmp(argv[i], "--no-churn")) packets = false;
        else if (!strcmp(argv[i], "--peer") && i + 1 < argc) {
            // a.b.c.d:port - where floatprobe says its peer lives to begin with
            char* spec = argv[++i];
            char* colon = strrchr(spec, ':');
            if (colon != NULL) {
                *colon = 0;
                peerPort = (USHORT)atoi(colon + 1);
            }
            IN_ADDR parsed;
            if (InetPtonA(AF_INET, spec, &parsed) == 1)
                peerAddr = ntohl(parsed.S_un.S_addr);
        }
        else {
            fprintf(stderr, "usage: %s [--mode mutate|mutate-p2p|unknown|churn|selfsend|ctrlself|p2pselfsend|listen|floatprobe|pendingconnect|multisocket|packet] [--seed N] [--seconds N] [--port N] [--no-packets|--no-churn]\n", argv[0]);
            return 2;
        }
    }
    if (g_seed == 0)
        g_seed = 1;     // xorshift never leaves zero

    printf("seed %u (pass --seed %u to repeat this run)\n", g_seed, g_seed);

    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);

    if (!strcmp(mode, "packet-child"))
        return run_packet_child((HANDLE)childHandle);

    HANDLE h = open_device();
    if (h == INVALID_HANDLE_VALUE)
        return 1;

    int rc;
    if (!strcmp(mode, "mutate"))
        rc = run_mutate(h, OVPN_MODE_MP);
    else if (!strcmp(mode, "mutate-p2p"))
        rc = run_mutate(h, OVPN_MODE_P2P);
    else if (!strcmp(mode, "unknown"))
        rc = run_unknown(h);
    else if (!strcmp(mode, "churn"))
        rc = run_churn(h, seconds, (USHORT)port, packets);
    else if (!strcmp(mode, "selfsend"))
        rc = run_selfsend(h, seconds, (USHORT)port, packets, false);
    else if (!strcmp(mode, "p2pselfsend"))
        rc = run_p2pselfsend(h, seconds, (USHORT)port);
    else if (!strcmp(mode, "ctrlself"))
        rc = run_selfsend(h, seconds, (USHORT)port, packets, true);
    else if (!strcmp(mode, "listen"))
        rc = run_listen(h, seconds, (USHORT)port);
    else if (!strcmp(mode, "pendingconnect"))
        rc = run_pendingconnect(h, peerAddr, peerPort);
    else if (!strcmp(mode, "floatprobe"))
        rc = run_floatprobe(h, seconds, (USHORT)port, peerAddr, peerPort);
    else if (!strcmp(mode, "multisocket"))
        rc = run_multisocket(h, (USHORT)port);
    else if (!strcmp(mode, "packet"))
        rc = run_packet(&h, (USHORT)port);
    else {
        fprintf(stderr, "unknown mode: %s\n", mode);
        rc = 2;
    }

    if (h != INVALID_HANDLE_VALUE)
        CloseHandle(h);
    printf("done\n");
    return rc;
}
