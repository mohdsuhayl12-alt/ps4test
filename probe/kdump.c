// kdump.c — post-kexploit kernel dump streamer
// PS4 fw 14.02 / 14.04, amd64 Orbis
//
// protocol (matches dump_receiver.py):
//   [8 bytes LE] magic     = 0x344F5053345350ULL  ("PS4DUMP4" in ASCII)
//   [8 bytes LE] kbase
//   [8 bytes LE] kern_size
//   then: pages in order, each:
//     [1 byte]   status   0x01 = data follows, 0x00 = unmapped (zero page)
//     [4096 bytes] page data  (only present when status == 0x01)
//   [8 bytes LE] trailer  = 0xDEADC0DEDEADC0DEULL

#include "kdump.h"
#include <string.h>

// ----------------------------------------------------------------
// reuse socket shims from kprobe.c
// ----------------------------------------------------------------
extern int  _sys_socket(int domain, int type, int proto);
extern int  _sys_connect(int fd, const void *addr, unsigned int len);
extern long _sys_write(int fd, const void *buf, size_t n);
extern int  _sys_close(int fd);

// ----------------------------------------------------------------
// protocol constants
// ----------------------------------------------------------------
#define DUMP_MAGIC   0x344F5053345350ULL   // "PS4DUMP4"
#define DUMP_TRAILER 0xDEADC0DEDEADC0DEULL
#define PAGE_SIZE    0x1000
#define STATUS_DATA  0x01
#define STATUS_ZERO  0x00

// ----------------------------------------------------------------
// send helpers — write full buffer, retry on short write
// ----------------------------------------------------------------
static int send_all(int fd, const void *buf, size_t len) {
    const uint8_t *p = (const uint8_t *)buf;
    size_t sent = 0;
    while (sent < len) {
        long n = _sys_write(fd, p + sent, len - sent);
        if (n <= 0) return -1;
        sent += (size_t)n;
    }
    return 0;
}

static int send_u64_le(int fd, uint64_t v) {
    uint8_t buf[8];
    buf[0] = (uint8_t)(v);
    buf[1] = (uint8_t)(v >> 8);
    buf[2] = (uint8_t)(v >> 16);
    buf[3] = (uint8_t)(v >> 24);
    buf[4] = (uint8_t)(v >> 32);
    buf[5] = (uint8_t)(v >> 40);
    buf[6] = (uint8_t)(v >> 48);
    buf[7] = (uint8_t)(v >> 56);
    return send_all(fd, buf, 8);
}

static int send_u8(int fd, uint8_t v) {
    return send_all(fd, &v, 1);
}

// ----------------------------------------------------------------
// connect to dump_receiver.py
// ----------------------------------------------------------------
struct orbis_sockaddr_in2 {
    uint8_t  sin_len;
    uint8_t  sin_family;
    uint16_t sin_port;
    uint32_t sin_addr;
    uint8_t  sin_zero[8];
};

static uint16_t htons2(uint16_t v) { return (uint16_t)((v >> 8) | (v << 8)); }

static uint32_t parse_ip(const char *s) {
    uint32_t r = 0; int sh = 24; uint32_t o = 0;
    for (; *s; s++) {
        if (*s == '.') { r |= (o & 0xFF) << sh; sh -= 8; o = 0; }
        else o = o * 10 + (*s - '0');
    }
    return r | ((o & 0xFF) << sh);
}

static int open_conn(const char *host, uint16_t port) {
    int fd = _sys_socket(2, 1, 6);
    if (fd < 0) return -1;
    struct orbis_sockaddr_in2 a;
    __builtin_memset(&a, 0, sizeof(a));
    a.sin_len    = sizeof(a);
    a.sin_family = 2;
    a.sin_port   = htons2(port);
    a.sin_addr   = __builtin_bswap32(parse_ip(host));
    if (_sys_connect(fd, &a, sizeof(a)) < 0) { _sys_close(fd); return -2; }
    return fd;
}

// ----------------------------------------------------------------
// kdump_run — stream kernel to dump_receiver.py
// ----------------------------------------------------------------
int kdump_run(kread_fn kread, uint64_t kbase, uint64_t kern_size,
              const char *host, uint16_t port,
              kdump_result_t *out) {

    __builtin_memset(out, 0, sizeof(*out));
    out->kbase     = kbase;
    out->kern_size = kern_size;

    // clamp to sane max (64 MB) in case phdr gave garbage
    if (kern_size == 0 || kern_size > 0x4000000)
        kern_size = 0x2000000;

    int fd = open_conn(host, port);
    if (fd < 0) { out->error = fd; return fd; }

    // header
    if (send_u64_le(fd, DUMP_MAGIC)   < 0) goto fail;
    if (send_u64_le(fd, kbase)        < 0) goto fail;
    if (send_u64_le(fd, kern_size)    < 0) goto fail;

    // pages
    uint8_t page[PAGE_SIZE];
    uint64_t npages = (kern_size + PAGE_SIZE - 1) / PAGE_SIZE;

    for (uint64_t i = 0; i < npages; i++) {
        uint64_t kva = kbase + i * PAGE_SIZE;
        int rc = kread(kva, page, PAGE_SIZE);

        if (rc < 0) {
            // unmapped — send zero status, no data
            out->pages_failed++;
            if (send_u8(fd, STATUS_ZERO) < 0) goto fail;
        } else {
            if (send_u8(fd, STATUS_DATA) < 0) goto fail;
            if (send_all(fd, page, PAGE_SIZE) < 0) goto fail;
            out->bytes_sent += PAGE_SIZE;
        }
    }

    // trailer
    if (send_u64_le(fd, DUMP_TRAILER) < 0) goto fail;

    _sys_close(fd);
    out->error = 0;
    return 0;

fail:
    _sys_close(fd);
    out->error = -10;
    return -10;
}
