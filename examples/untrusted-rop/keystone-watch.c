/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * keystone-watch  --  in-guest helper for Phase 10 ROP attestation.
 *
 * Phase 10 leaves the Security Monitor's preserve ring honest (no
 * depth heuristic, just latest-K round-robin), so the *only* way to
 * retain attack-time CTR samples is to fire the FREEZE_PROC_SATP
 * ioctl within ~K trap periods of the attack.  At ~10 kHz CTR
 * sampling and K=64 that is ~6 ms -- well under the latency of an
 * SSH-dispatched command from the host, so the freeze has to run
 * inside the guest.
 *
 * This tool runs in the guest userspace and issues two ioctls:
 *
 *   keystone-watch register <pid>
 *       resolves pid -> satp via KEYSTONE_IOC_GET_PROC_SATP, which
 *       side-effects an SBI_SM_CTR_WATCH_REGISTER on the SM.  Run
 *       BEFORE the exploit so the SM starts preserving frames for
 *       the daemon's page table.
 *
 *   keystone-watch freeze <pid>
 *       fires KEYSTONE_IOC_FREEZE_PROC_SATP, locking the ring at
 *       whatever the SM has captured so far.  Run AFTER the exploit
 *       (with just enough delay for the attack to propagate to the
 *       SM as a sampled trap).
 *
 *   keystone-watch listen <port>
 *       UDP listener mode.  Reads "freeze <pid>" or "register <pid>"
 *       datagrams from 127.0.0.1:<port> and runs the corresponding
 *       ioctl.  Used by the orchestration to bypass SSH's command
 *       startup latency: host sends a UDP datagram after exploit and
 *       this hits the kernel/SBI path in well under a millisecond.
 *
 * The orchestration script (run-from-host.sh) starts a listener
 * before sending the exploit, then sends the freeze datagram once
 * the attack has propagated.
 */
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

#include "shared/keystone_user.h"

static int keystone_open(void) {
  int fd = open("/dev/keystone_enclave", O_RDWR);
  if (fd < 0) perror("/dev/keystone_enclave");
  return fd;
}

static int do_register(uint32_t pid) {
  int fd = keystone_open();
  if (fd < 0) return 1;
  struct keystone_ioctl_get_proc_satp arg;
  memset(&arg, 0, sizeof(arg));
  arg.pid = pid;
  int rc = ioctl(fd, KEYSTONE_IOC_GET_PROC_SATP, &arg);
  if (rc != 0) {
    perror("KEYSTONE_IOC_GET_PROC_SATP");
    close(fd);
    return 2;
  }
  fprintf(stderr, "[keystone-watch] registered pid=%u satp=0x%llx\n",
          pid, (unsigned long long)arg.satp);
  close(fd);
  return 0;
}

static int do_freeze(uint32_t pid) {
  int fd = keystone_open();
  if (fd < 0) return 1;
  struct keystone_ioctl_get_proc_satp arg;
  memset(&arg, 0, sizeof(arg));
  arg.pid = pid;
  int rc = ioctl(fd, KEYSTONE_IOC_FREEZE_PROC_SATP, &arg);
  if (rc != 0) {
    perror("KEYSTONE_IOC_FREEZE_PROC_SATP");
    close(fd);
    return 2;
  }
  fprintf(stderr, "[keystone-watch] froze pid=%u satp=0x%llx\n",
          pid, (unsigned long long)arg.satp);
  close(fd);
  return 0;
}

static int do_listen(uint16_t port, uint32_t initial_pid) {
  int s = socket(AF_INET, SOCK_DGRAM, 0);
  if (s < 0) { perror("socket"); return 1; }

  struct sockaddr_in sa;
  memset(&sa, 0, sizeof(sa));
  sa.sin_family      = AF_INET;
  sa.sin_addr.s_addr = htonl(INADDR_ANY);
  sa.sin_port        = htons(port);
  if (bind(s, (struct sockaddr*)&sa, sizeof(sa)) < 0) {
    perror("bind"); close(s); return 2;
  }
  /* Phase 10: pre-register the daemon's watch synchronously at startup
   * (before binding completes) so the orchestration does not have to
   * round-trip an extra "register" datagram.  This shrinks the unfrozen
   * window from ~125 ms (UDP round-trip + sleep) to just the exploit
   * propagation + WATCH_DELAY -- critical because every busy-loop trap
   * during that window costs the SM a slow-path 256-CSR read. */
  if (initial_pid != 0) {
    int rc = do_register(initial_pid);
    if (rc != 0) {
      fprintf(stderr, "[keystone-watch] pre-register failed (%d)\n", rc);
      close(s); return rc;
    }
  }
  fprintf(stderr, "[keystone-watch] listening on UDP :%u\n", port);
  /* unbuffer stderr so the orchestration can sync on output */
  setvbuf(stderr, NULL, _IONBF, 0);

  for (;;) {
    char buf[128];
    ssize_t n = recv(s, buf, sizeof(buf) - 1, 0);
    if (n < 0) {
      if (errno == EINTR) continue;
      perror("recv"); close(s); return 3;
    }
    buf[n] = 0;
    /* strip trailing newline */
    while (n > 0 && (buf[n-1] == '\n' || buf[n-1] == '\r')) buf[--n] = 0;

    char cmd[16] = {0};
    uint32_t pid = 0;
    if (sscanf(buf, "%15s %u", cmd, &pid) != 2) {
      fprintf(stderr, "[keystone-watch] bad cmd: '%s'\n", buf);
      continue;
    }
    if (!strcmp(cmd, "register")) do_register(pid);
    else if (!strcmp(cmd, "freeze")) do_freeze(pid);
    else if (!strcmp(cmd, "quit"))   break;
    else fprintf(stderr, "[keystone-watch] unknown cmd: '%s'\n", cmd);
  }
  close(s);
  return 0;
}

int main(int argc, char* argv[]) {
  if (argc < 2) {
    fprintf(stderr,
        "Usage: %s register <pid>\n"
        "       %s freeze   <pid>\n"
        "       %s listen   <port> [<pid>]\n"
        "       (when <pid> is passed to listen, the helper auto-registers\n"
        "        the watch at startup -- no separate UDP register needed)\n",
        argv[0], argv[0], argv[0]);
    return 1;
  }
  if (!strcmp(argv[1], "register") && argc == 3)
    return do_register((uint32_t)strtoul(argv[2], NULL, 0));
  if (!strcmp(argv[1], "freeze")   && argc == 3)
    return do_freeze((uint32_t)strtoul(argv[2], NULL, 0));
  if (!strcmp(argv[1], "listen")   && (argc == 3 || argc == 4)) {
    uint32_t pid = (argc == 4) ? (uint32_t)strtoul(argv[3], NULL, 0) : 0;
    return do_listen((uint16_t)strtoul(argv[2], NULL, 0), pid);
  }
  fprintf(stderr, "unrecognised arguments\n");
  return 1;
}
