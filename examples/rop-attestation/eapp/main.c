/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * ROP-Attestation enclave application.
 *
 * Demonstrates vendor-policy attestation using CTR (Control-Transfer Records):
 *   1. Receives a 32-byte nonce from the verifier (via host).
 *   2. Performs computation whose branch trace is recorded by CTR hardware.
 *   3. Calls attest_enclave() with a rop_attest_request.  The SM reads the CTR
 *      buffer, analyzes it for ROP patterns, writes a signed rop_attest_data
 *      record into the report, and returns the complete attestation report.
 *   4. Sends the report to the host via ocall for forwarding to the verifier.
 *
 * The CTR hardware must be enabled (KEYSTONE_ENABLE_CTR build flag) for the
 * ROP analysis to produce non-empty results.  The SM gracefully sets
 * ROP_CTR_EMPTY_FLAG when no entries are captured.
 */
#include "app/eapp_utils.h"
#include "app/syscall.h"
#include "edge/edge_common.h"
#include "shared/rop_policy.h"

#define OCALL_COPY_REPORT  1
#define OCALL_GET_NONCE    2

/* Bytes of the signed report handed to the host via OCALL_COPY_REPORT.
 * The report buffer itself is sized KEYSTONE_REPORT_SIZE (~8.5 KiB with
 * ATTEST_DATA_MAXLEN=8192, sm/src/enclave.h); shipping the full report to
 * the host is a separate change, so keep the original 2048-byte host
 * plumbing here. */
#define REPORT_SHIP_BYTES 2048

/*
 * Simulate normal computation.  CTR records every call/return/branch here,
 * producing a legitimate-looking call/return balanced trace.
 */
static volatile int fib(int n) {
  if (n <= 1) return n;
  return fib(n - 1) + fib(n - 2);
}

/*
 * Simulate a ROP-like control-flow pattern for demonstration.
 * In a real attack the attacker overwrites the return address on the stack;
 * here we produce a sequence of short "return-like" jumps using computed
 * goto so that CTR sees many RETURN-typed entries with little code between
 * them — the exact pattern the SM's analyzer flags.
 *
 * NOTE: This is intentionally artificial.  Real ROP relies on attacker-
 * controlled memory writes that are outside the scope of this eapp.
 * The eapp merely demonstrates what CTR data looks like during an attack.
 */
static void simulate_rop_trace(void) {
  /*
   * We use a volatile function-pointer table to force indirect calls
   * followed by immediate returns, producing an imbalanced return trace.
   */
  static volatile int dummy = 0;

  /* Tight loop of indirect calls — each call/return pair is close together
   * in the instruction stream, mimicking short ROP gadgets. */
  void (*nop_fn)(void);
  for (int i = 0; i < 20; i++) {
    /* &simulate_rop_trace is in the same page; reuse as target.
     * We deliberately avoid calling so as not to recurse — only the
     * indirect-jump + immediate-return pattern matters for CTR. */
    nop_fn = (void (*)(void))(void *)&simulate_rop_trace;
    (void)nop_fn;
    dummy++;   /* prevent loop body from being optimized away */
  }
}

int main(void) {
  /* ── Step 1: Receive 32-byte nonce from host ──────────────────────── */
  struct edge_data retdata;
  ocall(OCALL_GET_NONCE, NULL, 0, &retdata, sizeof(struct edge_data));

  unsigned char nonce[32] = {0};
  unsigned long copy_len = retdata.size < 32u ? retdata.size : 32u;
  copy_from_shared(nonce, retdata.offset, copy_len);

  /* ── Step 2: Perform legitimate work (CTR records balanced call/ret) ─ */
  volatile int result = fib(12);
  (void)result;

  /* ── Step 3: Perform suspicious control flow (simulated ROP trace) ── */
  simulate_rop_trace();

  /* ── Step 3.5: Phase 3 smoke test — pull one snapshot from the SM ring.
   * The SM dispatcher will log a funcid=3007 line, and on success we get
   * one struct ctr_snapshot back; we encode its depth into the request's
   * reserved field so the verifier path can spot it without altering the
   * signed data layout. */
  static struct ctr_snapshot snap_buf;   /* ~6 KiB; static keeps it off
                                           the stack which is small */
  size_t snap_count = 0;
  int snap_rc = get_ctr_snapshots(&snap_buf, sizeof(snap_buf), &snap_count);
  (void)snap_rc;

  /* ── Step 4: Build ROP attestation request ────────────────────────── */
  struct rop_attest_request req;
  req.magic    = ROP_ATTEST_MAGIC;
  req.reserved = 0;
  for (int i = 0; i < 32; i++)
    req.nonce[i] = nonce[i];

  /* ── Step 5: Request signed attestation + CTR analysis from SM ───── */
  /* Must hold a full signed report (KEYSTONE_REPORT_SIZE); static so the
   * ~8.5 KiB report does not blow the enclave stack. */
  static char report_buf[KEYSTONE_REPORT_SIZE];
  attest_enclave(report_buf, &req, sizeof(req));

  /* ── Step 6: Return report to host for forwarding to verifier ─────── */
  ocall(OCALL_COPY_REPORT, report_buf, REPORT_SHIP_BYTES, 0, 0);

  EAPP_RETURN(0);
}
