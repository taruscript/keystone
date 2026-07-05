/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * monitor-rop enclave application (Phase 10 multi-frame).
 *
 * Walks the SM's per-satp preserve ring (latest K frames), copies each
 * frame's branch entries into a single struct monitor_report, and asks
 * the SM to sign it via attest_enclave().  The signature chain
 * (device_pubkey -> sm_pubkey -> enclave_pubkey) lets a remote verifier
 * check that this evidence was produced by THIS enclave on a
 * Phase-1-locked Keystone box, even if the host kernel is rooted.
 *
 * Phase 4: detection logic was moved out of the eapp.  Phase 10:
 * the eapp signs ALL K frames the SM observed under the watched satp
 * instead of picking one -- the verifier runs CFG checking on every
 * frame and reports a violation if any frame fails.  The verdict in
 * the report stays MONITOR_VERDICT_UNKNOWN; the verifier issues the
 * final judgement.
 *
 * The struct uses MONITOR_REPORT_MAGIC (not ROP_ATTEST_MAGIC) so the SM
 * treats the data as opaque and signs it verbatim.
 */
#include "app/eapp_utils.h"
#include "app/syscall.h"
#include "edge/edge_common.h"
#include "shared/rop_policy.h"

#define OCALL_COPY_REPORT      1
#define OCALL_GET_NONCE        2
#define OCALL_GET_BINARY_INFO  3   /* Phase 7 */

/* Phase 10: must be ≥ runtime rt_copy_buffer_1 size (4 pages = 16 KiB)
 * so the signed report copied back from the runtime fits without
 * truncation; the actual `struct report` is ~8.4 KiB with the bumped
 * ATTEST_DATA_MAXLEN=8192 (K=8 frames). */
#define REPORT_BUFSIZE     (16 * 1024)

/* ~6 KiB; placed in BSS so the eapp's small stack stays untouched.
 * Reused across all K ring slots. */
static struct ctr_snapshot snap;

static void pack_frame(struct monitor_frame *out, const struct ctr_snapshot *s) {
  uint32_t cap = s->depth < MAX_ROP_ENTRIES ? s->depth : MAX_ROP_ENTRIES;
  for (uint32_t i = 0; i < cap; i++)
    out->entries[i] = s->entries[i];
  out->mtime       = s->mtime;
  out->satp        = s->satp;
  out->depth       = s->depth;
  out->wrptr       = s->wrptr;
  out->alert_flags = s->alert_flags;
  out->entry_count = cap;
}

int main(void) {
  /* ── Step 1: Receive 32-byte nonce from host ──────────────────────── */
  struct edge_data retdata;
  ocall(OCALL_GET_NONCE, NULL, 0, &retdata, sizeof(struct edge_data));

  unsigned char nonce[32] = {0};
  unsigned long copy_len = retdata.size < 32u ? retdata.size : 32u;
  copy_from_shared(nonce, retdata.offset, copy_len);

  /* ── Step 2: Receive binary_info from host (Phase 7) ──────────────── */
  static struct binary_info bi;
  ocall(OCALL_GET_BINARY_INFO, NULL, 0, &retdata, sizeof(struct edge_data));
  if (retdata.size >= sizeof(bi))
    copy_from_shared(&bi, retdata.offset, sizeof(bi));

  /* ── Step 3: Initialize the report ───────────────────────────────── */
  static struct monitor_report report;
  for (size_t i = 0; i < sizeof(report); i++)
    ((unsigned char *)&report)[i] = 0;
  report.magic       = MONITOR_REPORT_MAGIC;
  report.version     = MONITOR_REPORT_VERSION;
  report.verdict     = MONITOR_VERDICT_UNKNOWN;
  for (int i = 0; i < 32; i++) report.nonce[i] = nonce[i];
  for (int i = 0; i < 32; i++) report.expected_binary_hash[i] = bi.sha3_256[i];

  /* Phase B (#2 Trusted Target Binding): hand the target .text bounds to
   * the SM so it measures the actually-mapped executable pages at attest
   * time (SM fills report.sm_code_* before signing).  sm_target_satp is
   * set below from a captured frame's REAL satp. */
  report.sm_text_base   = bi.text_base;
  report.sm_text_size   = bi.text_size;
  report.sm_target_satp = bi.target_satp;   /* fallback; overridden below */

  /* ── Step 4: Walk the SM's per-satp preserve ring and pack each
   *           captured frame into report.frames[].  When bi.target_satp
   *           is unset (no host-side pid resolution) we fall back to
   *           one global-ring snapshot so the report is still useful
   *           for tamper-drift inspection. */
  uint32_t packed = 0;
  if (bi.target_satp != 0) {
    for (unsigned int slot = 0;
         slot < MONITOR_FRAMES_MAX && packed < MONITOR_FRAMES_MAX;
         slot++) {
      size_t count = 0;
      int rc = get_ctr_watch_frame(&snap, sizeof(snap),
                                     (uintptr_t)bi.target_satp, slot,
                                     &count);
      if (rc != 0) break;            /* slot >= count, stop */
      pack_frame(&report.frames[packed++], &snap);
      if (slot + 1 >= count) break;  /* drained the ring */
    }
  }

  if (packed == 0) {
    size_t sn_count = 0;
    get_ctr_snapshots(&snap, sizeof(snap), &sn_count);
    if (sn_count > 0)
      pack_frame(&report.frames[packed++], &snap);
  }
  report.frame_count = packed;

  /* Phase B: prefer a captured frame's REAL satp for the SM measurement.
   * The driver hands us an Sv39-shaped satp (mode=8) reconstructed from
   * mm->pgd, but Linux here runs Sv57 (mode=0xa); the frame's satp is the
   * actual hardware value, so the SM walks the correct number of levels.
   * PPN is identical between the two. */
  if (packed > 0 && report.frames[0].satp != 0)
    report.sm_target_satp = report.frames[0].satp;

  /* ── Step 5: Sign via attest_enclave (magic != ROP_ATTEST_MAGIC ⇒ SM
   *           signs verbatim, no on-the-fly analysis) ──────────────── */
  static char report_buf[REPORT_BUFSIZE];
  attest_enclave(report_buf, &report, sizeof(report));

  /* ── Step 6: Hand the signed report to the host ────────────────────── */
  ocall(OCALL_COPY_REPORT, report_buf, REPORT_BUFSIZE, 0, 0);

  EAPP_RETURN(0);
}
