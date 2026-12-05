// kdump_entry.c — post-kexploit payload entry for kernel dump
// stage 2: runs after kexploit succeeds and kread is working
//
// call order (from your kexploit completion hook):
//   1. (kprobe stage already ran and called kdump_set_kbase)
//   2. wire chain_kread in kread_stub.c to your Akatsuki kread primitive
//   3. call kdump_entry()
//
// FILL: set DUMP_HOST to same PC IP as RECEIVER_HOST in payload_entry.c

#include "kprobe.h"
#include "kdump.h"

// ----------------------------------------------------------------
// FILL: match RECEIVER_HOST from payload_entry.c
// ----------------------------------------------------------------
#define DUMP_HOST  "192.168.0.118"   // FILL — same IP as payload_entry.c
#define DUMP_PORT  9998            // separate port from kprobe (9999)
                                   // start dump_receiver.py before triggering

// chain_kread is defined in kread_stub.c
// wire it there to your Akatsuki kernel read primitive
extern int chain_kread(uint64_t kva, void *dst, size_t len);

// kbase + kern_size from kprobe stage
static uint64_t g_kbase     = 0;
static uint64_t g_kern_size = 0;

// called from ps4_probe_entry() after kprobe succeeds
void kdump_set_kbase(uint64_t kbase, uint64_t kern_size) {
    g_kbase     = kbase;
    g_kern_size = kern_size;
}

// called after kexploit succeeds and chain_kread is live
void kdump_entry(void) {
    // re-derive kbase if kprobe stage didn't run first
    if (!g_kbase) {
        kprobe_result_t probe;
        kprobe_run(&probe);
        g_kbase     = probe.kbase;
        g_kern_size = probe.kern_size;
    }

    if (!g_kbase) return;

    kdump_result_t result;
    kdump_run(chain_kread, g_kbase, g_kern_size,
              DUMP_HOST, DUMP_PORT, &result);

    // result.bytes_sent / result.pages_failed available here
    // wire to your chain's debug output if you have one
    (void)result;
}
