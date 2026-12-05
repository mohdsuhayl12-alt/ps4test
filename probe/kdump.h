#pragma once
// kdump.h — post-kexploit kernel dump streamer
// runs after kernel r/w is established
// streams full kernel image to dump_receiver.py via TCP

#include <stdint.h>
#include <stddef.h>

// result of a dump run
typedef struct {
    uint64_t kbase;
    uint64_t kern_size;
    uint64_t bytes_sent;
    uint64_t pages_failed; // unmapped pages zeroed + counted
    int      error;        // 0 = ok
} kdump_result_t;

// kread primitive — fill this in with your chain's kernel read
// reads `len` bytes from kernel VA `kva` into user buffer `dst`
// return 0 on success, -1 on fault
typedef int (*kread_fn)(uint64_t kva, void *dst, size_t len);

// main entry — call after kexploit succeeds and kread is working
// host/port = dump_receiver.py address
// kbase = from kprobe_run() result, or re-derive here
int kdump_run(kread_fn kread, uint64_t kbase, uint64_t kern_size,
              const char *host, uint16_t port,
              kdump_result_t *out);
