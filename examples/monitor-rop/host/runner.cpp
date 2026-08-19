/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * monitor-rop host runner (Phase 3-3).
 *
 * Usage:
 *   monitor-runner <eapp> <eyrie-rt> <loader.bin> [--sm-bin <fw.bin>]
 *                  [--out <report.json>]
 *
 * Runs the monitor enclave.  The enclave queries the SM for a CTR snapshot,
 * runs ROP analysis locally, and asks the SM to sign the resulting verdict.
 * This runner just collects the signed report and prints the verdict.
 */
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iostream>
#include <string>

#include "monitor_host.h"
#include "verifier/Report.hpp"
#include "verifier/test_dev_key.h"
#include "shared/rop_policy.h"

extern "C" {
#include "common/sha3.h"
#include "shared/keystone_user.h"
}

#include <fcntl.h>
#include <sys/ioctl.h>
#include <unistd.h>

static void print_monitor_report(Report& report) {
  const void* data  = report.getDataSection();
  size_t      dsize = report.getDataSize();

  if (dsize < sizeof(struct monitor_report)) {
    printf("[host] data section %zu B too small for monitor_report\n", dsize);
    return;
  }

  const auto* mr = static_cast<const struct monitor_report*>(data);

  if (mr->magic != MONITOR_REPORT_MAGIC) {
    printf("[host] magic mismatch (0x%08x) -- not a monitor report\n",
           mr->magic);
    return;
  }

  printf("\n=== Monitor Report (version %u) ===\n", mr->version);
  printf("Nonce        : ");
  for (int i = 0; i < 32; i++) printf("%02x", mr->nonce[i]);
  printf("\n");
  printf("frame count    : %u (of MONITOR_FRAMES_MAX=%u)\n",
         mr->frame_count, MONITOR_FRAMES_MAX);

  uint32_t fc = mr->frame_count;
  if (fc > MONITOR_FRAMES_MAX) fc = MONITOR_FRAMES_MAX;
  uint32_t agg_alert = 0;
  for (uint32_t f = 0; f < fc; f++) {
    const auto& fr = mr->frames[f];
    agg_alert |= fr.alert_flags;
    printf("\n  --- Frame %u/%u ---\n", f + 1, MONITOR_FRAMES_MAX);
    printf("  mtime        : %lu\n", (unsigned long)fr.mtime);
    printf("  satp         : 0x%016lx\n", (unsigned long)fr.satp);
    printf("  CTR depth    : %u\n", fr.depth);
    printf("  WRPTR (HW)   : %u\n", fr.wrptr);
    printf("  Alert flags  : 0x%08x", fr.alert_flags);
    if (fr.alert_flags & CTR_ALERT_MSTATEEN_DRIFT)  printf(" [MSTATEEN_DRIFT]");
    if (fr.alert_flags & CTR_ALERT_SCTRCTL_DRIFT)   printf(" [SCTRCTL_DRIFT]");
    if (fr.alert_flags & CTR_ALERT_SCTRDEPTH_DRIFT) printf(" [SCTRDEPTH_DRIFT]");
    if (fr.alert_flags & CTR_ALERT_TVM_DRIFT)       printf(" [TVM_DRIFT]");
    printf("\n");
    printf("  evidence     : %u entries\n", fr.entry_count);
    if (fr.entry_count > 0) {
      uint32_t show = fr.entry_count < MAX_ROP_ENTRIES
                      ? fr.entry_count : MAX_ROP_ENTRIES;
      for (uint32_t i = 0; i < show; i++) {
        const auto& e = fr.entries[i];
        printf("    %3u  %-14s  0x%016lx  0x%016lx  %s\n",
               i, rop_branch_type_str(e.type),
               (unsigned long)e.from, (unsigned long)e.to,
               e.flags ? "yes" : "no");
      }
    }
  }

  const char* verdict_label =
      (mr->verdict == MONITOR_VERDICT_ROP)
        ? "*** ROP ATTACK DETECTED (legacy heuristic) ***"
      : (mr->verdict == MONITOR_VERDICT_UNKNOWN)
        ? "raw evidence signed (verdict pending CFG verification)"
      : agg_alert
        ? "tamper alert (CTR config drift)"
        : "no anomaly observed";
  printf("\nVerdict: %s\n", verdict_label);
}

int main(int argc, char* argv[]) {
  if (argc < 4) {
    fprintf(stderr,
            "Usage: %s <eapp> <eyrie-rt> <loader.bin> [--sm-bin <fw>] "
            "[--out <report.json>] [--daemon-binary <path>] "
            "[--text-base <hex>] [--text-size <hex>]\n", argv[0]);
    return 1;
  }

  const char* eapp_file       = argv[1];
  const char* rt_file         = argv[2];
  const char* ld_file         = argv[3];
  const char* sm_bin_file     = nullptr;
  const char* out_file        = nullptr;
  const char* daemon_bin      = nullptr;
  uint64_t    text_base       = 0;
  uint64_t    text_size       = 0;
  long        daemon_pid      = 0;     /* Phase 8: resolved to satp */
  const char* nonce_arg       = nullptr; /* #1: verifier-issued nonce */

  for (int i = 4; i < argc; i++) {
    if (strcmp(argv[i], "--sm-bin") == 0 && i + 1 < argc)
      sm_bin_file = argv[++i];
    else if (strcmp(argv[i], "--out") == 0 && i + 1 < argc)
      out_file = argv[++i];
    else if (strcmp(argv[i], "--daemon-binary") == 0 && i + 1 < argc)
      daemon_bin = argv[++i];
    else if (strcmp(argv[i], "--text-base") == 0 && i + 1 < argc)
      text_base = strtoull(argv[++i], nullptr, 0);
    else if (strcmp(argv[i], "--text-size") == 0 && i + 1 < argc)
      text_size = strtoull(argv[++i], nullptr, 0);
    else if (strcmp(argv[i], "--daemon-pid") == 0 && i + 1 < argc)
      daemon_pid = strtol(argv[++i], nullptr, 0);
    else if (strcmp(argv[i], "--nonce") == 0 && i + 1 < argc)
      nonce_arg = argv[++i];
  }

  /* Nonce (#1): prefer the verifier-issued challenge (--nonce <hex>) so
   * the freshness check at the verifier is meaningful.  Otherwise draw a
   * fresh 32-byte value from the kernel CSPRNG -- the old srand(42) seed
   * produced the SAME nonce on every run, which defeats replay
   * protection entirely. */
  char nonce_str[65] = {};
  if (nonce_arg) {
    if (strlen(nonce_arg) != 64) {
      fprintf(stderr, "[host] --nonce must be 64 hex chars (32 bytes)\n");
      return 1;
    }
    memcpy(nonce_str, nonce_arg, 64);
  } else {
    unsigned char nb[32];
    FILE* u = fopen("/dev/urandom", "rb");
    if (!u || fread(nb, 1, sizeof(nb), u) != sizeof(nb)) {
      fprintf(stderr, "[host] failed to read /dev/urandom for nonce\n");
      if (u) fclose(u);
      return 1;
    }
    fclose(u);
    for (int i = 0; i < 32; i++)
      snprintf(nonce_str + i * 2, 3, "%02x", nb[i]);
  }
  printf("[host] nonce: %s\n", nonce_str);

  Keystone::Params params;
  /* Phase 10: signed `struct report` is ~8.4 KiB (ATTEST_DATA_MAXLEN
   * =8192 holds K=8 frames in monitor_report), so the OCALL_COPY_REPORT
   * payload needs a slightly larger UTM than the 8 KiB default.  32
   * KiB leaves headroom above the report for the edge_call header
   * and the other ocall payloads. */
  params.setUntrustedSize(32 * 1024);
  /* The runtime allocates rt_copy_buffer_1/2 = 4 pages each (32 KiB
   * total) plus rt_snapshot_buffer = 8 KiB, and the eapp stores
   * struct monitor_report (~6 KiB) and report_buf (16 KiB) in its
   * BSS.  The default 512 KiB free-memory pool would be tight, so
   * bump to 1 MiB. */
  params.setFreeMemSize(1024 * 1024);
  MonitorHost host(eapp_file, rt_file, ld_file, params, std::string(nonce_str));

  /* Phase 7+8: if the orchestration script gave us a daemon binary
   * plus its .text bounds, hash the file and hand the bundle to the
   * eapp via OCALL_GET_BINARY_INFO.  When --daemon-pid is also passed,
   * resolve it to a Linux satp through the keystone-driver ioctl so
   * the SM can pin the snapshot search to that exact page table. */
  if (daemon_bin && text_size != 0) {
    /* Phase 10: the in-guest runner only needs the daemon's .text
     * bounds + its satp to pin the SM ring lookup.  The SHA3 of the
     * binary is recomputed by the host-side verifier (cfg_check.cpp),
     * which has the file on disk in a non-QEMU environment.  We tried
     * computing it here too, but the in-guest sha3_update SIGSEGVs
     * walking the std::vector storage past the first few KiB --
     * looks like a Buildroot RV64 libstdc++/malloc interaction.
     * Leave expected_binary_hash zeroed; verify.cpp treats that as
     * "host did not supply measurement" and falls back to CFG. */
    struct binary_info bi{};
    bi.text_base   = text_base;
    bi.text_size   = text_size;
    bi.target_satp = 0;
    (void)daemon_bin;  /* still useful as a path tag */

    if (daemon_pid > 0) {
      /* Phase 10: orchestration already registered the watch and froze
       * the preserve ring via the in-guest keystone-watch helper BEFORE
       * the exploit fired.  Here we only need the daemon's satp so the
       * eapp can ask the SM for the right ring slot.  Register is
       * idempotent on the SM side, freeze is now the helper's job. */
      int fd = open("/dev/keystone_enclave", O_RDWR);
      if (fd < 0) {
        perror("/dev/keystone_enclave");
      } else {
        struct keystone_ioctl_get_proc_satp arg{};
        arg.pid = (uint32_t)daemon_pid;
        if (ioctl(fd, KEYSTONE_IOC_GET_PROC_SATP, &arg) != 0)
          perror("KEYSTONE_IOC_GET_PROC_SATP");
        else
          bi.target_satp = arg.satp;
        close(fd);
      }
    }

    host.set_binary_info(bi);
    printf("[host] daemon text=[0x%lx, +0x%lx) satp=0x%lx (pid=%ld)"
           " -- expected_binary_hash deferred to verifier\n",
           (unsigned long)text_base, (unsigned long)text_size,
           (unsigned long)bi.target_satp, daemon_pid);
  }

  Report report = host.run();

  printf("\n[host] Checking attestation report signatures...\n");
  if (report.checkSignaturesOnly(_sanctum_dev_public_key))
    printf("[host] Signatures VALID\n");
  else
    printf("[host] Signatures INVALID\n");

  print_monitor_report(report);

  if (out_file) {
    std::ofstream f(out_file);
    if (f) {
      f << report.stringfy() << "\n";
      printf("\n[host] Report saved to %s\n", out_file);
    } else {
      perror(out_file);
    }
  } else {
    printf("\n[host] Report JSON:\n%s\n", report.stringfy().c_str());
  }

  (void)sm_bin_file;
  return 0;
}
