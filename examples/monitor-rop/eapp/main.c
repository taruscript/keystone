/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * monitor-rop enclave application (Phase 3-3).
 *
 * Pulls a CTR snapshot from the SM-private ring, runs ROP analysis on the
 * recorded branch entries, builds a struct monitor_report with the verdict,
 * and asks the SM to sign it via attest_enclave().  The signature chain
 * (device_pubkey -> sm_pubkey -> enclave_pubkey) lets a remote verifier
 * check that this verdict was produced by THIS enclave on a Phase-1-locked
 * Keystone box, even if the host kernel is rooted.
 *
 * The struct intentionally uses MONITOR_REPORT_MAGIC (not ROP_ATTEST_MAGIC)
 * so the SM treats the data as opaque and skips its own ROP analysis.
 */
#include "app/eapp_utils.h"
#include "app/syscall.h"
#include "edge/edge_common.h"
#include "shared/rop_policy.h"

#define OCALL_COPY_REPORT  1
#define OCALL_GET_NONCE    2

#define REPORT_BUFSIZE     2048

#define ROP_RETURN_EXCESS   0
#define ROP_GADGET_THRESH   3
#define ROP_SHORT_DISTANCE  32

/* ~6 KiB; placed in BSS so the eapp's small stack stays untouched. */
static struct ctr_snapshot snap;

static void analyze(struct monitor_report *out, const struct ctr_snapshot *s) {
  uint32_t ret_n = 0, call_n = 0, gad = 0;
  uint64_t prev_from = 0;
  int      have_prev = 0;
  uint32_t cap = s->depth < MAX_ROP_ENTRIES ? s->depth : MAX_ROP_ENTRIES;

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

  /* Capture up to MAX_ROP_ENTRIES of evidence into the signed report.  The
   * remaining snapshot entries stay in the SM ring for later queries. */
  for (uint32_t i = 0; i < cap; i++)
    out->entries[i] = s->entries[i];

  out->mtime        = s->mtime;
  out->satp         = s->satp;
  out->depth        = s->depth;
  out->alert_flags  = s->alert_flags;
  out->ret_count    = ret_n;
  out->call_count   = call_n;
  out->gadget_count = gad;
  out->entry_count  = cap;
  out->verdict =
    ((ret_n > call_n + (uint32_t)ROP_RETURN_EXCESS) ||
     (gad   > (uint32_t)ROP_GADGET_THRESH))
    ? MONITOR_VERDICT_ROP : MONITOR_VERDICT_NORMAL;
}

int main(void) {
  /* ── Step 1: Receive 32-byte nonce from host ──────────────────────── */
  struct edge_data retdata;
  ocall(OCALL_GET_NONCE, NULL, 0, &retdata, sizeof(struct edge_data));

  unsigned char nonce[32] = {0};
  unsigned long copy_len = retdata.size < 32u ? retdata.size : 32u;
  copy_from_shared(nonce, retdata.offset, copy_len);

  /* ── Step 1.5: ask the SM to land a tampered snapshot in the ring.
   * Only takes effect if the SM was built with KEYSTONE_DEBUG_TAMPER_SIM=1;
   * otherwise tamper_sim() returns SBI_ERR_SM_NOT_IMPLEMENTED and we just
   * see the natural ring contents.  Used to demonstrate that the
   * CTR_ALERT_SCTRCTL_DRIFT flag actually surfaces end-to-end. */
  (void)tamper_sim();

  /* ── Step 2: Pull the latest snapshot from the SM ring ─────────────── */
  size_t sn_count = 0;
  int rc = get_ctr_snapshots(&snap, sizeof(snap), &sn_count);
  (void)rc;

  /* ── Step 3: Build the monitor report ─────────────────────────────── */
  static struct monitor_report report;
  for (size_t i = 0; i < sizeof(report); i++)
    ((unsigned char *)&report)[i] = 0;
  report.magic   = MONITOR_REPORT_MAGIC;
  report.version = MONITOR_REPORT_VERSION;
  for (int i = 0; i < 32; i++) report.nonce[i] = nonce[i];

  if (sn_count > 0) {
    analyze(&report, &snap);
  } else {
    /* No data was available -- still sign the report so the verifier sees
     * the empty-ring condition rather than a missing report. */
    report.verdict = MONITOR_VERDICT_NORMAL;
  }

  /* ── Step 4: Sign via attest_enclave (magic != ROP_ATTEST_MAGIC ⇒ SM
   *           will sign verbatim, no on-the-fly analysis) ──────────── */
  static char report_buf[REPORT_BUFSIZE];
  attest_enclave(report_buf, &report, sizeof(report));

  /* ── Step 5: Hand the signed report to the host ────────────────────── */
  ocall(OCALL_COPY_REPORT, report_buf, REPORT_BUFSIZE, 0, 0);

  EAPP_RETURN(0);
}
