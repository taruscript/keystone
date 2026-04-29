/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * M-mode owned CTR snapshot ring for untrusted-side ROP attestation.
 *
 * The SM periodically samples the live CTR hardware (via the existing
 * SISELECT/SIREG indirect path) and copies the entries into a private
 * ring buffer protected by PMP.  Each snapshot is tagged with mtime
 * and satp so the analysis stage can filter by process and time window.
 *
 * Threat model: a kernel-rooted attacker cannot read or wipe these
 * snapshots because they live in the SM's PMP_NO_PERM region; CTR
 * itself is gated by mstateen0[CTR]=0 (Phase 1).  The snapshot ring
 * is the only authoritative record of past control transfers.
 *
 * Phase 2 only adds the data plane (this header + ctr_snapshot.c).
 * Phase 3 will expose snapshots to the monitor enclave via a new SBI.
 */
#ifndef _CTR_SNAPSHOT_H_
#define _CTR_SNAPSHOT_H_

#include <stdint.h>
#include "ctr_rop.h"   /* struct rop_ctr_entry, KEYSTONE_CTR_ENABLED */

#ifdef KEYSTONE_CTR_ENABLED

/* Each entry is 24 bytes; with depth=256 a single snapshot holds 6 KiB
 * of CTR data plus a small header.  RING_LEN=64 -> ~384 KiB total,
 * comfortably inside KEYSTONE_SMM_SIZE (2 MiB). */
#define CTR_SNAPSHOT_MAX_ENTRIES   256
#define CTR_SNAPSHOT_RING_LEN      64

/* Alert bits set when SM detects that the CTR config drifted from the
 * Phase 1 baseline at sample time.  Carried alongside the trace so the
 * monitor enclave can refuse a clean verdict if the HW was tampered
 * with between samples. */
#define CTR_ALERT_NONE             0u
#define CTR_ALERT_MSTATEEN_DRIFT   (1u << 0)  /* mstateen0[CTR|SVSLCT] != 0   */
#define CTR_ALERT_SCTRCTL_DRIFT    (1u << 1)  /* sctrctl   != CTRCTL_U_ENABLE */
#define CTR_ALERT_SCTRDEPTH_DRIFT  (1u << 2)  /* sctrdepth != SCTRDEPTH_MAX   */

struct ctr_snapshot {
  uint64_t mtime;           /* mtime CSR value at capture                  */
  uint64_t satp;            /* S-mode satp at capture (process identity)   */
  uint32_t depth;           /* number of valid entries[] below             */
  uint32_t alert_flags;     /* CTR_ALERT_* bitfield, 0 means HW intact     */
  struct rop_ctr_entry entries[CTR_SNAPSHOT_MAX_ENTRIES];
};

/* Capture one CTR snapshot into the next ring slot.  Walks every CTR
 * entry index, skips invalid ones, records satp and mtime, and verifies
 * mstateen0/sctrctl/sctrdepth against the Phase 1 baseline (raising
 * CTR_ALERT_* bits without attempting repair).  Caller must be in
 * M-mode. */
void ctr_snapshot_take(void);

/* Read-side helpers used by the future SBI in Phase 3.  Indices are
 * modulo CTR_SNAPSHOT_RING_LEN; ctr_snapshot_head() returns the index
 * of the slot that will be filled next, so the most recent snapshot is
 * at (head - 1) mod RING_LEN. */
uint32_t                   ctr_snapshot_head(void);
const struct ctr_snapshot *ctr_snapshot_get(uint32_t idx);

/* Register ctr_snapshot_take() as the OpenSBI machine-timer-interrupt
 * hook (see patches/opensbi/opensbi-keystone-ctr-mtimer-hook.patch).
 * Called once per hart from sm_init after keystone_ctr_init().  After
 * registration every kernel timer tick drives a snapshot, even when no
 * Keystone SBI is in flight (Phase 2-3b-A). */
void ctr_snapshot_register_mtimer_hook(void);

#endif /* KEYSTONE_CTR_ENABLED */
#endif /* _CTR_SNAPSHOT_H_ */
