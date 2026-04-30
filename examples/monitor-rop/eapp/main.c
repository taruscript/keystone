/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * monitor-rop enclave application.
 *
 * Pulls a CTR snapshot from the SM-private ring, copies the recorded
 * branch entries verbatim into a struct monitor_report, and asks the
 * SM to sign it via attest_enclave().  The signature chain
 * (device_pubkey -> sm_pubkey -> enclave_pubkey) lets a remote verifier
 * check that this evidence was produced by THIS enclave on a
 * Phase-1-locked Keystone box, even if the host kernel is rooted.
 *
 * Phase 4: detection logic was moved out of the eapp.  The report ships
 * raw evidence + tamper-drift alert bits + WRPTR + binary hash, and the
 * verdict is fixed at MONITOR_VERDICT_UNKNOWN -- the verifier runs CFG
 * checking against the vendor-supplied control-flow description and
 * issues the final judgement.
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

#define REPORT_BUFSIZE     2048

#define ROP_SHORT_DISTANCE  32  /* informational gadget-distance hint */

/* ~6 KiB; placed in BSS so the eapp's small stack stays untouched. */
static struct ctr_snapshot snap;

static void build_report(struct monitor_report *out, const struct ctr_snapshot *s) {
  uint32_t ret_n = 0, call_n = 0, gad = 0;
  uint64_t prev_from = 0;
  int      have_prev = 0;
  uint32_t cap = s->depth < MAX_ROP_ENTRIES ? s->depth : MAX_ROP_ENTRIES;

  /* Counts are kept as informational fields only; the verifier ignores
   * them when running CFG-based checking. */
  for (uint32_t i = 0; i < s->depth; i++) {
    uint32_t t    = s->entries[i].type;
    uint64_t from = s->entries[i].from;

    if (t == CTR_TYPE_RETURN) {
      ret_n++;
      if (have_prev && from > prev_from &&
          (from - prev_from) < (uint64_t)ROP_SHORT_DISTANCE)
        gad++;
    } else if (t == CTR_TYPE_DIRECT_CALL || t == CTR_TYPE_INDIRECT_CALL) {
      call_n++;
    }
    prev_from = from;
    have_prev = 1;
  }

  for (uint32_t i = 0; i < cap; i++)
    out->entries[i] = s->entries[i];

  out->mtime          = s->mtime;
  out->satp           = s->satp;
  out->depth          = s->depth;
  out->alert_flags    = s->alert_flags;
  out->ret_count      = ret_n;
  out->call_count     = call_n;
  out->gadget_count   = gad;
  out->entry_count    = cap;
  out->snapshot_wrptr = s->wrptr;
  /* expected_binary_hash[] is left zeroed here.  Phase 7 will wire an
   * OCALL so the host hands the daemon ELF SHA-256 to the eapp; until
   * then the verifier accepts a zero hash with a warning. */
  out->verdict        = MONITOR_VERDICT_UNKNOWN;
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

  /* ── Step 3: Pull the daemon-side snapshot from the SM ring ──────── */
  size_t sn_count = 0;
  if (bi.text_size != 0) {
    size_t found = 0;
    get_ctr_snapshot_by_range(&snap, sizeof(snap),
                                (uintptr_t)bi.text_base,
                                (uintptr_t)(bi.text_base + bi.text_size),
                                &found,
                                (uintptr_t)bi.target_satp);
    if (found) sn_count = 1;
  }
  /* Fallback: when no binary info was supplied OR no daemon-side
   * snapshot is currently in the ring, take the most recent one so the
   * report is still useful for tamper-drift inspection. */
  if (sn_count == 0)
    get_ctr_snapshots(&snap, sizeof(snap), &sn_count);

  /* ── Step 4: Build the monitor report ─────────────────────────────── */
  static struct monitor_report report;
  for (size_t i = 0; i < sizeof(report); i++)
    ((unsigned char *)&report)[i] = 0;
  report.magic   = MONITOR_REPORT_MAGIC;
  report.version = MONITOR_REPORT_VERSION;
  for (int i = 0; i < 32; i++) report.nonce[i] = nonce[i];

  if (sn_count > 0) {
    build_report(&report, &snap);
  } else {
    /* No data was available -- still sign the report so the verifier sees
     * the empty-ring condition rather than a missing report. */
    report.verdict = MONITOR_VERDICT_UNKNOWN;
  }
  /* Embed the daemon binary measurement supplied by the host so the
   * verifier can reject reports paired with the wrong CFG file. */
  for (int i = 0; i < 32; i++)
    report.expected_binary_hash[i] = bi.sha3_256[i];

  /* ── Step 5: Sign via attest_enclave (magic != ROP_ATTEST_MAGIC ⇒ SM
   *           will sign verbatim, no on-the-fly analysis) ──────────── */
  static char report_buf[REPORT_BUFSIZE];
  attest_enclave(report_buf, &report, sizeof(report));

  /* ── Step 6: Hand the signed report to the host ────────────────────── */
  ocall(OCALL_COPY_REPORT, report_buf, REPORT_BUFSIZE, 0, 0);

  EAPP_RETURN(0);
}
