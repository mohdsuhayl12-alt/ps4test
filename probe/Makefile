# Makefile — PS4 kprobe/kdump payload
# target: PS4 fw 14.x, amd64 Orbis (FreeBSD ABI)
#
# cross-toolchain: clang with PS4 SDK target, or bare amd64-elf clang
# the payload is a flat PIC object — no CRT, no stdlib, no dynamic linker
#
# FILL: set TOOLCHAIN_PREFIX to your PS4 SDK clang invocation
#       if using OpenOrbis: clang --target=x86_64-scei-ps4
#       if using bare llvm:  clang --target=x86_64-elf -ffreestanding

TOOLCHAIN_PREFIX ?= clang --target=x86_64-scei-ps4

CC      = $(TOOLCHAIN_PREFIX)
LD      = $(TOOLCHAIN_PREFIX)

CFLAGS  = \
    -O2 \
    -std=c11 \
    -ffreestanding \
    -fno-stack-protector \
    -fPIC \
    -fvisibility=hidden \
    -Wall \
    -Wno-unused-function \
    -Wno-builtin-requires-header

LDFLAGS = \
    -nostdlib \
    -shared \
    -Wl,--gc-sections

SRCS = \
    kprobe.c \
    kdump.c \
    orbis_net.c \
    kread_stub.c \
    payload_entry.c \
    kdump_entry.c

OBJS = $(SRCS:.c=.o)

TARGET = ps4probe.elf

all: $(TARGET)

$(TARGET): $(OBJS)
	$(LD) $(LDFLAGS) -o $@ $^

%.o: %.c
	$(CC) $(CFLAGS) -c -o $@ $<

clean:
	rm -f $(OBJS) $(TARGET)

.PHONY: all clean
