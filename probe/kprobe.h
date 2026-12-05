#pragma once
// kprobe.h — PS4 userland kernel probe header
// target: PS4 fw 14.02 / 14.04, amd64, Orbis (FreeBSD-based)
// runs from webkit RCE stage, before kexploit fires
// requires: SMAP disabled (standard on jailbroken PS4 up to 11.x+)

#include <stdint.h>
#include <stddef.h>

// ----------------------------------------------------------------
// result struct — filled by kprobe_run()
// ----------------------------------------------------------------
typedef struct {
    uint64_t kbase;         // kernel .text base (ELF header VA)
    uint64_t kern_size;     // bytes covered by first PT_LOAD
    uint64_t copyin;        // copyin() VA
    uint64_t copyout;       // copyout() VA
    uint64_t setuid;        // setuid() syscall handler VA
    uint64_t prison0;       // &prison0 (resolved pointer, not instruction VA)
    uint64_t rootvnode;     // &rootvnode (resolved pointer)
    uint64_t allproc;       // &allproc  (resolved pointer)
    uint64_t sysent;        // &sysent[] (resolved pointer)
    int      found;         // bitmask — bit N set = gadget[N] resolved
} kprobe_result_t;

// ----------------------------------------------------------------
// API
// ----------------------------------------------------------------

// main entry — call after webkit RCE, before kexploit
// returns 0 on success, negative on failure
int  kprobe_run(kprobe_result_t *out);

// serialize result to text — call after kprobe_run()
// writes "key=0xVAL\n" lines into buf[outsz]
// returns bytes written
int  kprobe_serialize(const kprobe_result_t *r, char *buf, size_t outsz);

// send serialized result to a host:port via raw TCP
// host = "1.2.3.4", port = 9999
// returns 0 on success
int  kprobe_exfil(const char *host, uint16_t port,
                  const char *buf, size_t len);
