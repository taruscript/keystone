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
#include <signal.h>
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
 * actually ran, then block in pause() so the daemon stops emitting
 * U-mode branches.
 *
 * Why pause() (Phase 10): the orchestration registers this satp on the
 * SM's explicit watch list via KEYSTONE_IOC_GET_PROC_SATP BEFORE the
 * exploit fires.  Once registered, the SM preserves snapshots for that
 * satp regardless of whether the daemon is in U-mode -- watch-slot
 * lifetime is decoupled from the rotating global snapshot ring.  The
 * daemon no longer needs to stay alive in U-mode to "advertise" itself.
 *
 * Why NOT a busy loop (Phase 7 era choice): a tight ~10 kHz branch
 * loop fills the HW CTR ring (256 deep) every ~25 ms, overwriting the
 * ROP RET sequence before any SM trap can sample it.  Empirically with
 * the previous `for (i<100000) x++; getpid()` loop: 240/240 captured
 * entries were that inner loop's backward branch and zero ROP RETs
 * survived to the report.
 *
 * After write+pause: the very last U-mode branches the daemon
 * executes are handle()'s epilogue RET (the first ROP gadget), the
 * rop_step chain, win()'s prologue, and the write/pause syscall
 * preludes.  Those stay in the HW CTR ring until the next M-mode trap
 * (timer tick, IPI from the freeze SBI, etc.) samples them into the
 * SM's preserve ring.  The verifier then sees real CTR_TYPE_RETURN
 * entries whose targets are not call-sites in the CFG. */
__attribute__((noinline, noreturn))
void win(void) {
    write(1, "*** ROP REACHED win() ***\n", 27);
    for (;;)
        pause();
}

/* Benign workload helpers.  Pure, in-.text computation: a DIRECT_CALL
 * to benign_step and its matching RETURN every iteration, plus the
 * loop's conditional branch.  Every edge is a legal CFG edge, so a
 * non-attacked device that runs this produces a TRACE VALID frame --
 * the "accept" (b=True) path of the vendor certificate protocol.  This
 * mirrors the rationale in win()'s comment: the SM's preserve ring is
 * sampled on watched-satp traps while this loop runs, so the frozen
 * frame holds legal control flow rather than a stale/empty window. */
__attribute__((noinline))
static int benign_step(int x) {
    return (x * 1103515245 + 12345) & 0x7fffffff;
}

__attribute__((noinline))
static void benign_work(void) {
    volatile int acc = 0;
    for (int i = 0; i < 20000000; i++)
        acc = benign_step(acc + i);
    (void)acc;
}

__attribute__((noinline))
static void handle(int fd) {
    char buf[64];
    write(fd, "daemon> ", 8);
    /* Deliberate stack overflow: 64-byte buffer, 4 KiB read. */
    ssize_t n = read(fd, buf, 4096);
    if (n > 0) write(fd, buf, (n > 64) ? 64 : (size_t)n);
    write(fd, "\n", 1);
    /* Benign request (no overflow): run a sustained legal workload so
     * the attestation captures a CFG-valid frame.  An overflowing
     * (attack) request skips this -- handle() returns straight into the
     * corrupted saved ra and the rop_step chain. */
    if (n > 0 && n <= 64)
        benign_work();
    /* On return saved ra is restored from the (possibly corrupted) stack. */
}

int main(void) {
    /* Benign clients (BENIGN=1 path) close right after sending, so the
     * daemon's reply write() hits a closed peer.  Without this the
     * default SIGPIPE terminates the daemon, its satp disappears before
     * attestation, and no frame is captured.  Ignoring SIGPIPE lets the
     * accept loop survive benign traffic and keep its watched satp. */
    signal(SIGPIPE, SIG_IGN);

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
