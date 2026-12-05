// kread_stub.c — chain_kread wired to Akatsuki's copyout primitive (Shape A)
//
// Akatsuki jailbreak.c:map_functions() sets:
//   copyout = (u64 (*)())((u64)off[30] + lVar3);
// FreeBSD copyout(kva, uva, len): copies `len` bytes from kernel VA `kva`
//                                  to user VA `uva`.
// Our kread: source = kva (kernel), dest = dst (our userland buf).

#include <stdint.h>
#include <stddef.h>

// Akatsuki's resolved copyout pointer — set by map_functions() after kexploit
typedef int (*copyout_fn)(const void *kva, void *uva, size_t len);
extern copyout_fn copyout;

// chain_kread — called by kdump_run() to stream kernel pages to PC
int chain_kread(uint64_t kva, void *dst, size_t len) {
    if (!copyout) return -1;
    return copyout((const void *)kva, dst, len);
}
