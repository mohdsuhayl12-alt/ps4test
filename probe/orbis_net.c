// orbis_net.c — Orbis (FreeBSD) socket syscall stubs
// resolves sceNet* from libSceNet at runtime via sceKernelDlsym
//
// PS4 fw 14.x: sceNet functions are in libSceNet.sprx (module id 0x11)
// sceKernelDlsym is available from webkit process via libkernel
//
// link this file into your payload alongside kprobe.c / kdump.c
//
// FILL: if your chain resolves functions a different way (e.g. via a
//       pre-built GOT table in your loader), replace the bodies of
//       _sys_socket/_sys_connect/_sys_write/_sys_close with direct calls
//       to your chain's wrappers and delete the resolver block below.

#include <stdint.h>
#include <stddef.h>

// ----------------------------------------------------------------
// sceKernelDlsym — provided by libkernel, always available in webkit proc
// signature: int sceKernelDlsym(int handle, const char *symbol, void **addrp)
// ----------------------------------------------------------------
typedef int (*dlsym_fn)(int handle, const char *sym, void **out);

// ----------------------------------------------------------------
// libSceNet handle — SCE_KERNEL_MODULEID_LIBSCENET = 0x2001
// on fw 11.x–14.x this handle is stable; look it up with
// sceKernelGetModuleInfo if it ever changes
// ----------------------------------------------------------------
#define SCE_NET_MODULE_HANDLE  0x2001

// ----------------------------------------------------------------
// function pointer slots — filled once by orbis_net_init()
// ----------------------------------------------------------------
typedef int   (*sceNetSocket_fn)(const char *name, int domain, int type, int proto);
typedef int   (*sceNetConnect_fn)(int fd, const void *addr, unsigned int len);
typedef int   (*sceNetSend_fn)(int fd, const void *buf, unsigned int len, int flags);
typedef int   (*sceNetSocketClose_fn)(int fd);

static sceNetSocket_fn      g_sceNetSocket      = 0;
static sceNetConnect_fn     g_sceNetConnect     = 0;
static sceNetSend_fn        g_sceNetSend        = 0;
static sceNetSocketClose_fn g_sceNetSocketClose = 0;

// ----------------------------------------------------------------
// sceKernelDlsym — located from libkernel export table by your loader
// FILL: set this pointer before calling orbis_net_init()
//       e.g.  g_dlsym = (dlsym_fn)your_loader_resolve("sceKernelDlsym");
// ----------------------------------------------------------------
dlsym_fn g_dlsym = 0;

// ----------------------------------------------------------------
// orbis_net_init — call once after webkit RCE, before kprobe_exfil
// returns 0 on success, -1 if dlsym not set, -2 if any symbol missing
// ----------------------------------------------------------------
int orbis_net_init(void) {
    if (!g_dlsym) return -1;

    if (g_dlsym(SCE_NET_MODULE_HANDLE, "sceNetSocket",      (void **)&g_sceNetSocket)      != 0) return -2;
    if (g_dlsym(SCE_NET_MODULE_HANDLE, "sceNetConnect",     (void **)&g_sceNetConnect)     != 0) return -2;
    if (g_dlsym(SCE_NET_MODULE_HANDLE, "sceNetSend",        (void **)&g_sceNetSend)        != 0) return -2;
    if (g_dlsym(SCE_NET_MODULE_HANDLE, "sceNetSocketClose", (void **)&g_sceNetSocketClose) != 0) return -2;

    return 0;
}

// ----------------------------------------------------------------
// _sys_socket/_sys_connect/_sys_write/_sys_close
// called by kprobe.c / kdump.c — do not rename
// ----------------------------------------------------------------
int _sys_socket(int domain, int type, int proto) {
    if (!g_sceNetSocket) return -1;
    // sceNetSocket takes a debug name as first arg; unused by kernel
    return g_sceNetSocket("ps4probe", domain, type, proto);
}

int _sys_connect(int fd, const void *addr, unsigned int len) {
    if (!g_sceNetConnect) return -1;
    return g_sceNetConnect(fd, addr, len);
}

long _sys_write(int fd, const void *buf, size_t n) {
    if (!g_sceNetSend) return -1;
    return (long)g_sceNetSend(fd, buf, (unsigned int)n, 0);
}

int _sys_close(int fd) {
    if (!g_sceNetSocketClose) return -1;
    return g_sceNetSocketClose(fd);
}
