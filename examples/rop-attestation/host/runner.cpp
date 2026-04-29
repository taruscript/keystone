/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * rop-attestation host runner.
 *
 * Usage:
 *   rop-runner <eapp> <eyrie-rt> <loader.bin> [--sm-bin <fw.bin>]
 *              [--out <report.json>]
 *
 * Runs the enclave, collects the signed attestation report containing CTR-based
 * ROP analysis, prints it, and (optionally) saves it as JSON for the standalone
 * verifier.
 */
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iostream>
#include <string>

#include "rop_host.h"
#include "verifier/Report.hpp"
#include "verifier/test_dev_key.h"
#include "shared/rop_policy.h"

static void print_rop_analysis(Report& report) {
  const void* data  = report.getDataSection();
  size_t      dsize = report.getDataSize();

  if (dsize < sizeof(struct rop_attest_data)) {
    printf("[verifier] data section too small (%zu bytes) — not an ROP report\n",
           dsize);
    return;
  }

  const auto* rd = static_cast<const struct rop_attest_data*>(data);

  if (rd->magic != ROP_ATTEST_MAGIC) {
    printf("[verifier] magic mismatch (0x%08x) — not an ROP report\n",
           rd->magic);
    return;
  }

  printf("\n=== ROP Attestation Report (version %u) ===\n", rd->version);
  printf("Nonce      : ");
  for (int i = 0; i < 32; i++) printf("%02x", rd->nonce[i]);
  printf("\n");

  printf("Flags      : 0x%08x", rd->flags);
  if (rd->flags & ROP_DETECTED_FLAG)  printf(" [ROP_DETECTED]");
  if (rd->flags & ROP_CTR_EMPTY_FLAG) printf(" [CTR_EMPTY — enable CTR]");
  printf("\n");

  printf("ret_count  : %u\n", rd->ret_count);
  printf("call_count : %u\n", rd->call_count);
  printf("gadgets    : %u\n", rd->gadget_count);
  printf("CTR entries: %u\n", rd->entry_count);

  if (rd->entry_count > 0) {
    printf("\n  idx  type            from               to                 misp\n");
    printf("  ---  --------------  -----------------  -----------------  ----\n");
    uint32_t show = rd->entry_count < MAX_ROP_ENTRIES
                    ? rd->entry_count : MAX_ROP_ENTRIES;
    for (uint32_t i = 0; i < show; i++) {
      const auto& e = rd->entries[i];
      printf("  %3u  %-14s  0x%016lx  0x%016lx  %s\n",
             i,
             rop_branch_type_str(e.type),
             (unsigned long)e.from,
             (unsigned long)e.to,
             e.flags ? "yes" : "no");
    }
  }

  printf("\nVendor policy verdict: %s\n",
         (rd->flags & ROP_DETECTED_FLAG)
           ? "*** UNINTENDED USE (ROP ATTACK DETECTED) ***"
           : "normal operation");
}

int main(int argc, char* argv[]) {
  if (argc < 4) {
    fprintf(stderr,
            "Usage: %s <eapp> <eyrie-rt> <loader.bin> [--sm-bin <fw>] "
            "[--out <report.json>]\n", argv[0]);
    return 1;
  }

  const char* eapp_file   = argv[1];
  const char* rt_file     = argv[2];
  const char* ld_file     = argv[3];
  const char* sm_bin_file = nullptr;
  const char* out_file    = nullptr;

  for (int i = 4; i < argc; i++) {
    if (strcmp(argv[i], "--sm-bin") == 0 && i + 1 < argc)
      sm_bin_file = argv[++i];
    else if (strcmp(argv[i], "--out") == 0 && i + 1 < argc)
      out_file = argv[++i];
  }

  /* Generate a random 32-byte nonce (hex string passed to enclave) */
  srand(42);
  char nonce_str[65] = {};
  for (int i = 0; i < 32; i++)
    snprintf(nonce_str + i * 2, 3, "%02x", rand() & 0xff);
  printf("[host] nonce: %s\n", nonce_str);

  Keystone::Params params;

  RopHost host(eapp_file, rt_file, ld_file, params, std::string(nonce_str));
  Report report = host.run();

  /* ── Signature check (quick host-side debug) ─────────────────────── */
  printf("\n[host] Checking attestation report signatures...\n");
  if (report.checkSignaturesOnly(_sanctum_dev_public_key))
    printf("[host] Signatures VALID\n");
  else
    printf("[host] Signatures INVALID\n");

  /* ── Print CTR / ROP analysis ────────────────────────────────────── */
  print_rop_analysis(report);

  /* ── Save JSON for standalone verifier ──────────────────────────── */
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
