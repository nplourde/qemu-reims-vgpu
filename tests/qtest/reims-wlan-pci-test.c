/*
 * QTest for reims-wlan-pci: the rings and the radio socket.
 *
 * A fake helper is a unix SEQPACKET socket the test binds before boot: the
 * device dials it by itself, which is half the test. Registers are written
 * through the BAR the test maps itself (no firmware runs under qtest), and
 * rings and frames live at plain guest addresses the test fills.
 *
 * This work is licensed under the terms of the GNU GPL, version 2 or later.
 * See the COPYING file in the top-level directory.
 */

#include "qemu/osdep.h"
#include <poll.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <sys/un.h>
#include "qemu/module.h"
#include "libqtest.h"
#include "hw/net/reims-wlan-pci.h"
#include "net/reims-wlan-wire.h"

/* Where the test puts the BAR, the rings and the frames. */
#define BAR_BASE   0xf0000000ull
#define RX_RING    0x01000000ull
#define TX_RING    0x01001000ull
#define RX_BUFFERS 0x01002000ull
#define TX_BUFFER  0x01003000ull
#define RING_COUNT 8

/* The device's connected socket, set by helper_accept. */
static int radio_fd = -1;

static void helper_send(const uint8_t *msg, size_t len);

static uint32_t reg_readl(QTestState *q, uint64_t off)
{
    return qtest_readl(q, BAR_BASE + off);
}

static void reg_writel(QTestState *q, uint64_t off, uint32_t val)
{
    qtest_writel(q, BAR_BASE + off, val);
}

static uint64_t reg_readq(QTestState *q, uint64_t off)
{
    return qtest_readq(q, BAR_BASE + off);
}

static void reg_writeq(QTestState *q, uint64_t off, uint64_t val)
{
    qtest_writeq(q, BAR_BASE + off, val);
}

/* Waits for a register to reach a value: an event that arrived on the
 * socket lands in the main loop whenever the loop gets there, never before
 * the next qtest command is guaranteed, so registers settle asynchronously. */
static void reg_waitl(QTestState *q, uint64_t off, uint32_t want)
{
    int i;

    for (i = 0; i < 200; i++) {
        if (reg_readl(q, off) == want) {
            return;
        }
        usleep(10000);
    }
    g_assert_cmphex(reg_readl(q, off), ==, want);
}

/* PCI config through ports, the way tests without libqos do it. Every
 * access here is dword aligned. */
static uint32_t cfg_readl(QTestState *q, int devfn, int off)
{
    g_assert_cmpuint(off % 4, ==, 0);
    qtest_outl(q, 0xcf8, 0x80000000u | ((uint32_t)devfn << 8) | (off & ~3));
    return qtest_inl(q, 0xcfc);
}

static void cfg_writel(QTestState *q, int devfn, int off, uint32_t val)
{
    g_assert_cmpuint(off % 4, ==, 0);
    qtest_outl(q, 0xcf8, 0x80000000u | ((uint32_t)devfn << 8) | (off & ~3));
    qtest_outl(q, 0xcfc, val);
}

static int find_device(QTestState *q)
{
    int devfn;

    for (devfn = 0; devfn < 256; devfn++) {
        uint32_t vn = cfg_readl(q, devfn, 0x00);
        if ((vn & 0xffff) == 0x1234 && (vn >> 16) == 0x574c) {
            return devfn;
        }
    }
    return -1;
}

/* The fake helper: a listener the device dials. */
static int helper_bind(const char *path)
{
    struct sockaddr_un addr = { .sun_family = AF_UNIX };
    int fd;

    fd = socket(PF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    g_assert(fd >= 0);
    strncpy(addr.sun_path, path, sizeof addr.sun_path - 1);
    g_assert(bind(fd, (struct sockaddr *)&addr, sizeof addr) == 0);
    g_assert(listen(fd, 2) == 0);
    return fd;
}

static void poll_in(int fd)
{
    struct pollfd pfd = { .fd = fd, .events = POLLIN };

    g_assert(poll(&pfd, 1, 5000) == 1);
}

/* Waits for the device to dial, then says hello: the helper is the one
 * that announces the wire version, and the device's RADIO comes up on it. */
static void helper_accept(int fd, uint8_t *buf, size_t cap)
{
    uint8_t hello[2] = { REIMS_WLAN_MSG_HELLO, REIMS_WLAN_WIRE_VERSION };

    g_assert(cap >= sizeof hello);
    g_assert(buf != NULL);
    poll_in(fd);
    radio_fd = accept(fd, NULL, NULL);
    g_assert(radio_fd >= 0);
    helper_send(hello, sizeof hello);
}

/* Receives one wire message, failing the test when none arrives. */
static ssize_t helper_recv(uint8_t *buf, size_t cap)
{
    ssize_t n;

    poll_in(radio_fd);
    n = recv(radio_fd, buf, cap, 0);
    g_assert(n > 0);
    return n;
}

static void helper_send(const uint8_t *msg, size_t len)
{
    g_assert(send(radio_fd, msg, len, MSG_NOSIGNAL) == (ssize_t)len);
}

/* A message holding one frame, written by hand: tag, count, one entry. */
static size_t one_frame(uint8_t *buf, uint8_t tag, const uint8_t *frame,
                        size_t len)
{
    buf[0] = tag;
    buf[1] = 1;
    buf[2] = 0;
    buf[3] = len & 0xff;
    buf[4] = len >> 8;
    memcpy(buf + 5, frame, len);
    return 5 + len;
}

static void set_desc(QTestState *q, uint64_t ring, unsigned slot,
                     uint32_t len, uint64_t addr)
{
    uint8_t raw[16] = { 0 };
    uint64_t le = cpu_to_le64(addr);

    *(uint32_t *)raw = cpu_to_le32(len);
    memcpy(raw + 8, &le, sizeof le);
    qtest_memwrite(q, ring + (uint64_t)slot * 16, raw, sizeof raw);
}

static uint32_t desc_len(QTestState *q, uint64_t ring, unsigned slot)
{
    uint8_t raw[16];

    qtest_memread(q, ring + (uint64_t)slot * 16, raw, sizeof raw);
    return le32_to_cpu(*(uint32_t *)raw);
}

/* The whole bring-up a guest driver does, and a frame each way. */
static void test_radio(void)
{
    char path[] = "/tmp/reims-wlan-XXXXXX";
    uint8_t msg[512], frame[24], back[24];
    QTestState *q;
    ssize_t n;
    int fd, devfn, i;

    /* mkdtemp-style: borrow mkstemp for a name nobody else has. */
    fd = mkstemp(path);
    close(fd);
    unlink(path);
    fd = helper_bind(path);

    q = qtest_initf("-machine q35 -device reims-wlan-pci,radio=%s", path);

    devfn = find_device(q);
    g_assert_cmpint(devfn, >=, 0);
    g_assert_cmpuint(cfg_readl(q, devfn, 0x08) >> 16, ==, 0x0280);

    /* Map the BAR, answer memory and bus mastering, take the device's call,
     * and watch RADIO come up on its own. */
    cfg_writel(q, devfn, 0x10, (uint32_t)BAR_BASE);
    cfg_writel(q, devfn, 0x04, cfg_readl(q, devfn, 0x04) | 0x6);
    g_assert_cmpuint(reg_readl(q, REIMS_WLAN_REG_ID), ==, 0x52574c50);
    g_assert_cmpuint(reg_readl(q, REIMS_WLAN_REG_VERSION), ==, 1);
    helper_accept(fd, msg, sizeof msg);
    reg_waitl(q, REIMS_WLAN_REG_RADIO, 1);

    /* Rings on. Interrupts are observed through INT_STATUS, no MSI here. */
    reg_writeq(q, REIMS_WLAN_REG_RX_BASE, RX_RING);
    reg_writel(q, REIMS_WLAN_REG_RX_COUNT, RING_COUNT);
    reg_writeq(q, REIMS_WLAN_REG_TX_BASE, TX_RING);
    reg_writel(q, REIMS_WLAN_REG_TX_COUNT, RING_COUNT);
    reg_writel(q, REIMS_WLAN_REG_INT_ENABLE, 7);
    reg_writel(q, REIMS_WLAN_REG_CONTROL, REIMS_WLAN_CTRL_ENABLE);
    g_assert_cmpuint(reg_readq(q, REIMS_WLAN_REG_RX_BASE), ==, RX_RING);

    /* RX: one frame from the helper into a ring slot. */
    for (i = 0; i < 24; i++) {
        frame[i] = 0x80 + i;
    }
    for (i = 0; i < RING_COUNT; i++) {
        set_desc(q, RX_RING, i, 128, RX_BUFFERS + i * 256);
    }
    n = one_frame(msg, REIMS_WLAN_MSG_RX_FRAMES, frame, 24);
    helper_send(msg, n);
    reg_waitl(q, REIMS_WLAN_REG_RX_PRODUCER, 1);
    g_assert_cmpuint(reg_readl(q, REIMS_WLAN_REG_INT_STATUS) &
                     REIMS_WLAN_INT_RX, ==, REIMS_WLAN_INT_RX);
    qtest_memread(q, RX_BUFFERS, back, 24);
    g_assert_cmpmem(back, 24, frame, 24);
    g_assert_cmpuint(desc_len(q, RX_RING, 0), ==, 24);
    g_assert_cmpuint(reg_readl(q, REIMS_WLAN_REG_STAT_RX), ==, 1);

    /* Fill the ring; the frame after the last slot is dropped and counted,
     * and the consumer advancing makes room again. */
    for (i = 1; i < RING_COUNT; i++) {
        n = one_frame(msg, REIMS_WLAN_MSG_RX_FRAMES, frame, 24);
        helper_send(msg, n);
    }
    n = one_frame(msg, REIMS_WLAN_MSG_RX_FRAMES, frame, 24);
    helper_send(msg, n);
    reg_waitl(q, REIMS_WLAN_REG_RX_PRODUCER, RING_COUNT);
    reg_waitl(q, REIMS_WLAN_REG_STAT_DROP, 1);
    reg_writel(q, REIMS_WLAN_REG_RX_CONSUMER, RING_COUNT);
    n = one_frame(msg, REIMS_WLAN_MSG_RX_FRAMES, frame, 24);
    helper_send(msg, n);
    reg_waitl(q, REIMS_WLAN_REG_RX_PRODUCER, RING_COUNT + 1);

    /* TX: the guest fills a slot, kicks, and the fake helper sees a
     * TxFrames message carrying exactly that frame. */
    set_desc(q, TX_RING, 0, 24, TX_BUFFER);
    qtest_memwrite(q, TX_BUFFER, frame, 24);
    reg_writel(q, REIMS_WLAN_REG_TX_PRODUCER, 1);
    reg_writel(q, REIMS_WLAN_REG_TX_KICK, 1);
    n = helper_recv(msg, sizeof msg);
    g_assert_cmpint(n, ==, 5 + 24);
    g_assert_cmpuint(msg[0], ==, REIMS_WLAN_MSG_TX_FRAMES);
    g_assert_cmpuint(reims_wlan_wire_get16(msg + 1), ==, 1);
    g_assert_cmpmem(msg + 5, 24, frame, 24);
    g_assert_cmpuint(reg_readl(q, REIMS_WLAN_REG_TX_CONSUMER), ==, 1);
    g_assert_cmpuint(reg_readl(q, REIMS_WLAN_REG_STAT_TX), ==, 1);
    g_assert_cmpuint(reg_readl(q, REIMS_WLAN_REG_INT_STATUS) &
                     REIMS_WLAN_INT_TX, ==, REIMS_WLAN_INT_TX);

    /* The radio going away is an event, and RADIO says so; and the device
     * redials by itself, within its two-second retry. */
    close(radio_fd);
    radio_fd = -1;
    reg_waitl(q, REIMS_WLAN_REG_RADIO, 0);
    helper_accept(fd, msg, sizeof msg);
    reg_waitl(q, REIMS_WLAN_REG_RADIO, 1);

    qtest_quit(q);
    close(radio_fd);
    close(fd);
    unlink(path);
}

/* Control registers reach the wire: the MAC kick and the channel. */
static void test_control(void)
{
    char path[] = "/tmp/reims-wlan-XXXXXX";
    uint8_t msg[64];
    const uint8_t want_mac[6] = { 0xef, 0xbe, 0x00, 0x00, 0xaa, 0x00 };
    QTestState *q;
    int fd, devfn;

    fd = mkstemp(path);
    close(fd);
    unlink(path);
    fd = helper_bind(path);
    q = qtest_initf("-machine q35 -device reims-wlan-pci,radio=%s", path);

    devfn = find_device(q);
    g_assert_cmpint(devfn, >=, 0);
    cfg_writel(q, devfn, 0x10, (uint32_t)BAR_BASE);
    cfg_writel(q, devfn, 0x04, cfg_readl(q, devfn, 0x04) | 0x6);
    helper_accept(fd, msg, sizeof msg);

    reg_writel(q, REIMS_WLAN_REG_MAC_LO, 0x0000beefu);
    reg_writel(q, REIMS_WLAN_REG_MAC_HI, 0x000000aau);
    reg_writel(q, REIMS_WLAN_REG_MAC_KICK, 1);
    g_assert_cmpuint(helper_recv(msg, sizeof msg), ==, 7);
    g_assert_cmpuint(msg[0], ==, REIMS_WLAN_MSG_SET_MAC);
    g_assert_cmpmem(msg + 1, 6, want_mac, 6);

    reg_writel(q, REIMS_WLAN_REG_CHANNEL_REQ, 149);
    g_assert_cmpuint(helper_recv(msg, sizeof msg), ==, 3);
    g_assert_cmpuint(msg[0], ==, REIMS_WLAN_MSG_SET_CHANNEL);
    g_assert_cmpuint(reims_wlan_wire_get16(msg + 1), ==, 149);
    g_assert_cmpuint(reg_readl(q, REIMS_WLAN_REG_CHANNEL), ==, 149);

    qtest_quit(q);
    close(radio_fd);
    close(fd);
    unlink(path);
}

/* ------------------------------------------------------------------ *
 * The synthetic AP: association over the airwaves, Ethernet over a
 * multicast netdev. The group and port must agree with the -netdev line.
 */
/* Point-to-point UDP with the netdev: QEMU receives on AP_QEMU_LOCAL and
 * sends to AP_TEST_LISTEN; the test binds the latter and sends to the
 * former. */
#define AP_QEMU_LOCAL  31234
#define AP_TEST_LISTEN 31235
#define AP_MAC_LO 0x00adde02u           /* the guest wears 02:de:ad:00:00:01 */
#define AP_MAC_HI 0x00000001u

static const uint8_t ap_sta[6]   = { 0x02, 0xde, 0xad, 0x00, 0x01, 0x00 };
static const uint8_t ap_bssid[6] = { 0x00, 0xde, 0xad, 0x00, 0x01, 0x00 };
static const uint8_t ap_peer[6]  = { 0x08, 0x00, 0x2b, 0x00, 0x00, 0x07 };

static int netdev_open(void)
{
    struct sockaddr_in a = {
        .sin_family = AF_INET,
.sin_port = htons(AP_TEST_LISTEN),
        .sin_addr.s_addr = inet_addr("127.0.0.1"),
    };
    int fd = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0);

    g_assert(fd >= 0);
    g_assert(bind(fd, (struct sockaddr *)&a, sizeof a) == 0);
    return fd;
}

static void netdev_send(int fd, const uint8_t *buf, size_t len)
{
    struct sockaddr_in a = {
        .sin_family = AF_INET,
.sin_port = htons(AP_QEMU_LOCAL),
        .sin_addr.s_addr = inet_addr("127.0.0.1"),
    };

    g_assert(sendto(fd, buf, len, 0, (struct sockaddr *)&a, sizeof a) ==
             (ssize_t)len);
}

/* Receives a datagram the AP bridged. */
static ssize_t netdev_recv_frame(int fd, uint8_t *buf, size_t cap, size_t want)
{
    struct pollfd pfd = { .fd = fd, .events = POLLIN };
    ssize_t n;

    for (;;) {
        g_assert(poll(&pfd, 1, 5000) == 1);
        n = recv(fd, buf, cap, 0);
        g_assert(n > 0);
        if ((size_t)n == want) {
            return n;
        }
    }
}

/* An 802.11 header as the guest would put it on the wire. */
static size_t mk_hdr(uint8_t *f, uint8_t fc0, uint8_t fc1, const uint8_t *a1,
                     const uint8_t *a2, const uint8_t *a3)
{
    f[0] = fc0;
    f[1] = fc1;
    f[2] = f[3] = 0;
    memcpy(f + 4, a1, 6);
    memcpy(f + 10, a2, 6);
    memcpy(f + 16, a3, 6);
    f[22] = f[23] = 0;
    return 24;
}

static size_t mk_ssid(uint8_t *f, size_t n)
{
    f[n] = 0;
    f[n + 1] = 5;
    memcpy(f + n + 2, "reims", 5);
    return n + 7;
}

static unsigned tx_next;

/* Puts a frame on the TX ring and kicks; the drain is synchronous. */
static void tx_frame(QTestState *q, const uint8_t *frame, size_t len)
{
    unsigned slot = tx_next % RING_COUNT;

    qtest_memwrite(q, TX_BUFFER + slot * 256, frame, len);
    set_desc(q, TX_RING, slot, len, TX_BUFFER + slot * 256);
    tx_next++;
    reg_writel(q, REIMS_WLAN_REG_TX_PRODUCER, tx_next);
    reg_writel(q, REIMS_WLAN_REG_TX_KICK, 1);
}

/* Waits for one delivered frame whose first byte is want_fc0, discarding
 * the others - beacons arrive on the AP's own schedule. */
static size_t rx_take(QTestState *q, uint8_t want_fc0, uint8_t *raw)
{
    uint32_t cons = reg_readl(q, REIMS_WLAN_REG_RX_CONSUMER);
    uint8_t desc[16];
    int i;

    for (i = 0; i < 250; i++) {
        uint32_t prod = reg_readl(q, REIMS_WLAN_REG_RX_PRODUCER);

        while (prod != cons) {
            uint32_t len;

            qtest_memread(q, RX_RING + (uint64_t)(cons % RING_COUNT) * 16,
                          desc, 16);
            len = le32_to_cpu(*(uint32_t *)desc);
            qtest_memread(q, RX_BUFFERS + (uint64_t)(cons % RING_COUNT) * 256,
                          raw, len);
            cons++;
            reg_writel(q, REIMS_WLAN_REG_RX_CONSUMER, cons);
            if (raw[0] == want_fc0) {
                return len;
            }
        }
        usleep(20000);
    }
    g_assert_not_reached();
}

/* The body of an Ethernet frame worth bridging: DA, SA, IPv4-ish. */
static size_t mk_eth(uint8_t *e, const uint8_t *da, const uint8_t *sa)
{
    memcpy(e, da, 6);
    memcpy(e + 6, sa, 6);
    e[12] = 0x08;
    e[13] = 0x00;
    memset(e + 14, 0x5a, 30);
    return 44;
}

static void test_ap(void)
{
    char path[] = "/tmp/reims-wlan-XXXXXX";
    uint8_t frame[256], raw[256], eth[72];
    QTestState *q;
    int fd, listener, devfn, i;
    size_t n;

    /* The radio socket stays a listener nobody hands a hello to: the AP
     * does not need the radio, and a guest with no helper still gets its
     * access point. */
    fd = mkstemp(path);
    close(fd);
    unlink(path);
    listener = helper_bind(path);

    q = qtest_initf("-machine q35 "
                    "-netdev dgram,id=apn,local.type=inet,local.host=127.0.0.1,"
                    "local.port=%d,remote.type=inet,remote.host=127.0.0.1,"
                    "remote.port=%d "
                    "-device reims-wlan-pci,radio=%s,netdev=apn",
                    AP_QEMU_LOCAL, AP_TEST_LISTEN, path);

    devfn = find_device(q);
    cfg_writel(q, devfn, 0x10, (uint32_t)BAR_BASE);
    cfg_writel(q, devfn, 0x04, cfg_readl(q, devfn, 0x04) | 0x6);

    reg_writeq(q, REIMS_WLAN_REG_RX_BASE, RX_RING);
    reg_writel(q, REIMS_WLAN_REG_RX_COUNT, RING_COUNT);
    reg_writeq(q, REIMS_WLAN_REG_TX_BASE, TX_RING);
    reg_writel(q, REIMS_WLAN_REG_TX_COUNT, RING_COUNT);
    for (i = 0; i < RING_COUNT; i++) {
        set_desc(q, RX_RING, i, 200, RX_BUFFERS + i * 256);
    }
    reg_writel(q, REIMS_WLAN_REG_CHANNEL_REQ, 149);
    reg_writel(q, REIMS_WLAN_REG_MAC_LO, AP_MAC_LO);
    reg_writel(q, REIMS_WLAN_REG_MAC_HI, AP_MAC_HI);
    reg_writel(q, REIMS_WLAN_REG_MAC_KICK, 1);
    reg_writel(q, REIMS_WLAN_REG_CONTROL, REIMS_WLAN_CTRL_ENABLE);

    fd = netdev_open();

    /* The beacon comes unasked: the BSS exists on channel 149, open, and
     * it names itself. */
    n = rx_take(q, 0x80, raw);
    g_assert_cmpuint(raw[4], ==, 0xff);           /* to the broadcast ... */
    g_assert_cmpmem(raw + 10, 6, ap_bssid, 6);    /* ... from the BSSID */
    {
        size_t off = 24 + 12;                     /* past the fixed part */
        bool ssid = false, chan = false;

        while (off + 2 <= n) {
            if (raw[off] == 0 && raw[off + 1] == 5 &&
                memcmp(raw + off + 2, "reims", 5) == 0) {
                ssid = true;
            }
            if (raw[off] == 3 && raw[off + 1] == 1 && raw[off + 2] == 149) {
                chan = true;
            }
            off += 2 + raw[off + 1];
        }
        g_assert(ssid);                           /* it names itself */
        g_assert(chan);                           /* on channel 149 */
    }

    /* Probe, authenticate, associate: three answers, in order. */
    static const uint8_t bcast[6] = { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff };
    n = mk_hdr(frame, 0x40, 0, bcast, ap_sta, bcast);
    memset(frame + n, 0, 10);
    n = mk_ssid(frame, n + 10);
    tx_frame(q, frame, n);
    n = rx_take(q, 0x50, raw);                    /* probe response */
    g_assert_cmpmem(raw + 4, 6, ap_sta, 6);
    g_assert_cmpmem(raw + 10, 6, ap_bssid, 6);
    g_assert(memmem(raw, n, "reims", 5) != NULL);

    n = mk_hdr(frame, 0xb0, 0, ap_bssid, ap_sta, ap_bssid);
    memset(frame + n, 0, 6);
    frame[n + 2] = 1;                             /* open, transaction 1 */
    tx_frame(q, frame, n + 6);
    n = rx_take(q, 0xb0, raw);                    /* authentication */
    g_assert_cmpuint(raw[24 + 2], ==, 2);         /* transaction 2 */
    g_assert_cmpuint(raw[24 + 4], ==, 0);         /* accepted */

    n = mk_hdr(frame, 0x00, 0, ap_bssid, ap_sta, ap_bssid);
    memset(frame + n, 0, 4);
    n = mk_ssid(frame, n + 4);
    tx_frame(q, frame, n);
    n = rx_take(q, 0x10, raw);                    /* association response */
    g_assert_cmpuint(raw[24 + 2], ==, 0);         /* status: success */
    g_assert_cmpuint(raw[24 + 5], ==, 0x80);      /* AID 1, associated */

    /* Bridged out: a ToDS frame with an RFC 1042 body becomes the very
     * Ethernet frame on the netdev. */
    n = mk_eth(eth, ap_peer, ap_sta);
    n = mk_hdr(frame, 0x08, 0x01, ap_bssid, ap_sta, ap_peer);
    memcpy(frame + n, "\xaa\xaa\x03\x00\x00\x00\x08\x00", 8);
    memcpy(frame + n + 8, eth + 14, 30);
    tx_frame(q, frame, n + 38);
    netdev_recv_frame(fd, raw, sizeof raw, 44);
    g_assert_cmpmem(raw, 44, eth, 44);

    /* Bridged in: Ethernet on the netdev becomes a FromDS frame to the
     * one station. (The test's own send also loops back on the group; the
     * AP's answer is what the ring sees.) */
    n = mk_eth(eth, ap_sta, ap_peer);
    netdev_send(fd, eth, 44);
    n = rx_take(q, 0x08, raw);
    g_assert_cmpuint((raw[1] & 0x03), ==, 0x02);  /* FromDS */
    g_assert_cmpmem(raw + 4, 6, ap_sta, 6);
    g_assert_cmpmem(raw + 10, 6, ap_bssid, 6);
    g_assert_cmpmem(raw + 16, 6, ap_peer, 6);     /* addr3: the source */
    g_assert_cmpmem(raw + 24, 6, "\xaa\xaa\x03\x00\x00\x00", 6);
    g_assert_cmpuint(raw[30], ==, 0x08);
    g_assert_cmpuint(raw[31], ==, 0x00);
    g_assert_cmpmem(raw + 32, 30, eth + 14, 30);

    /* Deauth: the AP forgets, and the frames it has taken are its own. */
    n = mk_hdr(frame, 0xc0, 0, ap_bssid, ap_sta, ap_bssid);
    frame[n] = 1;
    frame[n + 1] = 0;
    tx_frame(q, frame, n + 2);
    g_assert_cmpuint(reg_readl(q, REIMS_WLAN_REG_STAT_TX), ==, 5);

    qtest_quit(q);
    close(fd);
    close(listener);
    close(radio_fd);
    radio_fd = -1;
    unlink(path);
}

/* Local experiment: identities are acknowledged asynchronously, never by a
 * successful socket send. Late responses cannot complete a newer operation. */
static void test_identities(void)
{
    char path[] = "/tmp/reims-identities-XXXXXX";
    uint8_t hello[] = { 1, 1, 1, 0, 0, 0 };
    uint8_t msg[32], result[9] = { REIMS_WLAN_MSG_IDENTITY_RESULT };
    uint32_t old_sequence;
    int fd = mkstemp(path), devfn;
    QTestState *q;

    close(fd);
    unlink(path);
    fd = helper_bind(path);
    q = qtest_initf("-machine q35 -device reims-wlan-pci,radio=%s", path);
    devfn = find_device(q);
    g_assert_cmpint(devfn, >=, 0);
    cfg_writel(q, devfn, 0x10, BAR_BASE);
    cfg_writel(q, devfn, 0x04, 6);
    poll_in(fd);
    radio_fd = accept(fd, NULL, NULL);
    g_assert_cmpint(radio_fd, >=, 0);
    helper_send(hello, sizeof(hello));
    reg_waitl(q, REIMS_WLAN_REG_CAPS, REIMS_WLAN_CAP_IDENTITIES);
    g_assert_cmpint(helper_recv(msg, sizeof(msg)), ==, 13);
    g_assert_cmpint(msg[5], ==, 1);
    g_assert_cmpint(msg[6], ==, 0); /* initial AWDL disabled */
    memcpy(result + 1, msg + 1, 4);
    helper_send(result, sizeof(result));
    reg_waitl(q, REIMS_WLAN_REG_AWDL_STATUS, 2);

    reg_writel(q, REIMS_WLAN_REG_AWDL_LO, 0x03020102);
    reg_writel(q, REIMS_WLAN_REG_AWDL_HI, 0x0504);
    reg_writel(q, REIMS_WLAN_REG_AWDL_ENABLE, 1);
    reg_writel(q, REIMS_WLAN_REG_AWDL_KICK, 17);
    g_assert_cmpuint(reg_readl(q, REIMS_WLAN_REG_AWDL_SEQ), ==, 17);
    g_assert_cmpuint(reg_readl(q, REIMS_WLAN_REG_AWDL_STATUS), ==, 1);
    g_assert_cmpint(helper_recv(msg, sizeof(msg)), ==, 13);
    g_assert_cmpmem(msg + 7, 6, "\x02\x01\x02\x03\x04\x05", 6);
    old_sequence = reims_wlan_wire_get32(msg + 1);
    memcpy(result + 1, msg + 1, 4);
    helper_send(result, sizeof(result) - 1); /* malformed result is ignored */
    g_assert_cmpuint(reg_readl(q, REIMS_WLAN_REG_AWDL_STATUS), ==, 1);
    helper_send(result, sizeof(result));
    reg_waitl(q, REIMS_WLAN_REG_AWDL_STATUS, 2);

    reg_writel(q, REIMS_WLAN_REG_AWDL_ENABLE, 0);
    reg_writel(q, REIMS_WLAN_REG_AWDL_KICK, 18);
    g_assert_cmpint(helper_recv(msg, sizeof(msg)), ==, 13);
    g_assert_cmpuint(reims_wlan_wire_get32(msg + 1), !=, old_sequence);
    helper_send(result, sizeof(result)); /* stale completion */
    g_assert_cmpuint(reg_readl(q, REIMS_WLAN_REG_AWDL_STATUS), ==, 1);
    memcpy(result + 1, msg + 1, 4);
    helper_send(result, sizeof(result));
    reg_waitl(q, REIMS_WLAN_REG_AWDL_STATUS, 2);

    reg_writel(q, REIMS_WLAN_REG_AWDL_ENABLE, 2);
    reg_writel(q, REIMS_WLAN_REG_AWDL_KICK, 19);
    g_assert_cmpuint(reg_readl(q, REIMS_WLAN_REG_AWDL_STATUS), ==, 3);
    close(radio_fd);
    radio_fd = -1;
    reg_waitl(q, REIMS_WLAN_REG_CAPS, 0);
    reg_waitl(q, REIMS_WLAN_REG_AWDL_STATUS, 5);
    /* Reconnect to a legacy helper: no capability, no identity messages. */
    helper_accept(fd, msg, sizeof(msg));
    reg_waitl(q, REIMS_WLAN_REG_RADIO, 1);
    g_assert_cmpuint(reg_readl(q, REIMS_WLAN_REG_CAPS), ==, 0);
    reg_writel(q, REIMS_WLAN_REG_AWDL_KICK, 20);
    g_assert_cmpuint(reg_readl(q, REIMS_WLAN_REG_AWDL_STATUS), ==, 5);

    qtest_quit(q);
    close(radio_fd);
    radio_fd = -1;
    close(fd);
    unlink(path);
}

int main(int argc, char **argv)
{
    g_test_init(&argc, &argv, NULL);
    qtest_add_func("/reims-wlan-pci/radio", test_radio);
    qtest_add_func("/reims-wlan-pci/control", test_control);
    qtest_add_func("/reims-wlan-pci/ap", test_ap);
    qtest_add_func("/reims-wlan-pci/identities", test_identities);
    return g_test_run();
}
