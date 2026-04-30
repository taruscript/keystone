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
  printf("Snapshot mtime : %lu\n", (unsigned long)mr->mtime);
  printf("Snapshot satp  : 0x%016lx\n", (unsigned long)mr->satp);
  printf("CTR depth      : %u\n", mr->depth);
  printf("WRPTR (HW)     : %u\n", mr->snapshot_wrptr);
  printf("Alert flags    : 0x%08x", mr->alert_flags);
  if (mr->alert_flags & CTR_ALERT_MSTATEEN_DRIFT)  printf(" [MSTATEEN_DRIFT]");
  if (mr->alert_flags & CTR_ALERT_SCTRCTL_DRIFT)   printf(" [SCTRCTL_DRIFT]");
  if (mr->alert_flags & CTR_ALERT_SCTRDEPTH_DRIFT) printf(" [SCTRDEPTH_DRIFT]");
  printf("\n");
  printf("ret / call     : %u / %u  (informational)\n",
         mr->ret_count, mr->call_count);
  printf("gadget chains  : %u\n", mr->gadget_count);
  printf("evidence count : %u (of MAX_ROP_ENTRIES=%u)\n",
         mr->entry_count, MAX_ROP_ENTRIES);

  if (mr->entry_count > 0) {
    printf("\n  idx  type            from               to                 misp\n");
    printf("  ---  --------------  -----------------  -----------------  ----\n");
    uint32_t show = mr->entry_count < MAX_ROP_ENTRIES
                    ? mr->entry_count : MAX_ROP_ENTRIES;
    for (uint32_t i = 0; i < show; i++) {
      const auto& e = mr->entries[i];
      printf("  %3u  %-14s  0x%016lx  0x%016lx  %s\n",
             i,
             rop_branch_type_str(e.type),
             (unsigned long)e.from,
             (unsigned long)e.to,
             e.flags ? "yes" : "no");
    }
  }

  const char* verdict_label =
      (mr->verdict == MONITOR_VERDICT_ROP)
        ? "*** ROP ATTACK DETECTED (legacy heuristic) ***"
      : (mr->verdict == MONITOR_VERDICT_UNKNOWN)
        ? "raw evidence signed (verdict pending CFG verification)"
      : (mr->alert_flags)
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
  }

  /* Generate a random 32-byte nonce */
  srand(42);
  char nonce_str[65] = {};
  for (int i = 0; i < 32; i++)
    snprintf(nonce_str + i * 2, 3, "%02x", rand() & 0xff);
  printf("[host] nonce: %s\n", nonce_str);

  Keystone::Params params;
  MonitorHost host(eapp_file, rt_file, ld_file, params, std::string(nonce_str));

  /* Phase 7+8: if the orchestration script gave us a daemon binary
   * plus its .text bounds, hash the file and hand the bundle to the
   * eapp via OCALL_GET_BINARY_INFO.  When --daemon-pid is also passed,
   * resolve it to a Linux satp through the keystone-driver ioctl so
   * the SM can pin the snapshot search to that exact page table. */
  if (daemon_bin && text_size != 0) {
    std::ifstream bf(daemon_bin, std::ios::binary);
    if (!bf) { perror(daemon_bin); return 1; }
    std::vector<uint8_t> bytes(
        (std::istreambuf_iterator<char>(bf)),
         std::istreambuf_iterator<char>());
    struct binary_info bi{};
    sha3((void*)bytes.data(), bytes.size(), bi.sha3_256, 32);
    bi.text_base   = text_base;
    bi.text_size   = text_size;
    bi.target_satp = 0;

    if (daemon_pid > 0) {
      int fd = open("/dev/keystone_enclave", O_RDWR);
      if (fd < 0) {
        perror("/dev/keystone_enclave");
      } else {
        struct keystone_ioctl_get_proc_satp arg{};
        arg.pid = (uint32_t)daemon_pid;
        if (ioctl(fd, KEYSTONE_IOC_GET_PROC_SATP, &arg) != 0) {
          perror("KEYSTONE_IOC_GET_PROC_SATP");
        } else {
          bi.target_satp = arg.satp;
        }
        close(fd);
      }
    }

    host.set_binary_info(bi);
    printf("[host] daemon binary hashed (SHA3-256) text=[0x%lx, +0x%lx)"
           " satp=0x%lx (pid=%ld)\n",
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
