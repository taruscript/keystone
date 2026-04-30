/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * untrusted-rop -- vulnerable Linux daemon for the untrusted-side ROP
 * detection demo (the userspace port of the original telnet-rop eapp).
 *
 * Listens on 127.0.0.1:17777, reads attacker-supplied bytes into a
 * 64-byte stack buffer with no length check, and falls through into
 * its own epilogue.  When the saved ra slot is overwritten the
 * function returns into rop_step, a naked ld-ra/ret gadget that lets
 * exploit.py chain N hops terminating in win().
 *
 * The daemon's branch trace (lots of CTR_TYPE_RETURN with no matching
 * CALL) is what the SM's snapshot ring captures and the monitor enclave
 * later signs off on.
 *
 * Build (cross-compile only): -static -no-pie -fno-stack-protector -O0.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>

#define DAEMON_PORT 17777

/*
 * Naked: no prologue / epilogue.  Each hop pops the next 8 bytes from
 * the attacker-controlled stack into ra and returns to it, yielding
 * exactly one CTR_TYPE_RETURN entry without any matching CALL.
 */
__attribute__((naked, noinline))
void rop_step(void) {
    asm volatile(
        "ld   ra, 0(sp)\n"
        "addi sp, sp, 8\n"
        "ret\n"
    );
}

/* End of the chain: a visible side-effect so we know the exploit
 * actually ran, then keep the process burning U-mode + tripping
 * syscalls so its satp continues to land in fresh SM-ring snapshots.
 *
 * Why not pause()?  pause() blocks in the kernel and the daemon
 * generates no further U-mode traps, so its satp gets evicted from
 * the SM ring within ~250ms (the ring rotates at multi-kHz from
 * timer/IPI traps).  Phase 8 wires the host's pid->satp resolution
 * through to a SM-side filter, but a satp the SM cannot see in any
 * ring slot is no use.  Sustaining a tight busy loop with frequent
 * syscalls keeps a daemon-tagged snapshot continuously available. */
__attribute__((noinline, noreturn))
void win(void) {
    write(1, "*** ROP REACHED win() ***\n", 27);
    volatile unsigned long x = 0;
    for (;;) {
        for (int i = 0; i < 100000; i++) x++;
        (void)getpid();   /* triggers a trap; SM samples CTR */
    }
}

__attribute__((noinline))
static void handle(int fd) {
    char buf[64];
    write(fd, "daemon> ", 8);
    /* Deliberate stack overflow: 64-byte buffer, 4 KiB read. */
    ssize_t n = read(fd, buf, 4096);
    if (n > 0) write(fd, buf, (n > 64) ? 64 : (size_t)n);
    write(fd, "\n", 1);
    /* On return saved ra is restored from the corrupted stack. */
}

int main(void) {
    int s = socket(AF_INET, SOCK_STREAM, 0);
    if (s < 0) { perror("socket"); return 1; }

    int one = 1;
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));

    struct sockaddr_in a = {0};
    a.sin_family = AF_INET;
    a.sin_port   = htons(DAEMON_PORT);
    a.sin_addr.s_addr = htonl(INADDR_ANY);

    if (bind(s, (struct sockaddr *)&a, sizeof(a)) < 0) { perror("bind"); return 1; }
    if (listen(s, 1) < 0) { perror("listen"); return 1; }

    /* Print the gadget addresses on stderr so the exploit script does
     * not have to re-run objdump every rebuild. */
    fprintf(stderr,
            "[daemon] rop_step=%p win=%p (port %d)\n",
            (void *)rop_step, (void *)win, DAEMON_PORT);
    fflush(stderr);

    for (;;) {
        int c = accept(s, NULL, NULL);
        if (c < 0) { perror("accept"); continue; }
        handle(c);
        close(c);
    }
    return 0;
}
