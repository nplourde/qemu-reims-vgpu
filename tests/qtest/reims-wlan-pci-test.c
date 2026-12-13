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

int main(int argc, char **argv)
{
    g_test_init(&argc, &argv, NULL);
    qtest_add_func("/reims-wlan-pci/radio", test_radio);
    qtest_add_func("/reims-wlan-pci/control", test_control);
    return g_test_run();
}
