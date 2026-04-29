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
#include "ctr_rop.h"          /* KEYSTONE_CTR_ENABLED guard, struct rop_ctr_entry */
#include "rop_policy.h"       /* shared struct ctr_snapshot, CTR_ALERT_* */

#ifdef KEYSTONE_CTR_ENABLED

/* SM-private ring depth.  64 slots * sizeof(ctr_snapshot) ~= 384 KiB,
 * comfortably inside KEYSTONE_SMM_SIZE (2 MiB). */
#define CTR_SNAPSHOT_RING_LEN      64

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

/* Step C: ring slot of the most recent snapshot with non-zero
 * alert_flags, or CTR_SNAPSHOT_NO_ALERT when nothing has tripped a
 * baseline-drift check.  Maintained by ctr_snapshot_take(). */
#define CTR_SNAPSHOT_NO_ALERT  0xffffffffu
uint32_t ctr_snapshot_last_alert(void);

/* Register ctr_snapshot_take() as the OpenSBI machine-timer-interrupt
 * hook (see patches/opensbi/opensbi-keystone-ctr-mtimer-hook.patch).
 * Called once per hart from sm_init after keystone_ctr_init().  After
 * registration every kernel timer tick drives a snapshot, even when no
 * Keystone SBI is in flight (Phase 2-3b-A). */
void ctr_snapshot_register_mtimer_hook(void);

#endif /* KEYSTONE_CTR_ENABLED */
#endif /* _CTR_SNAPSHOT_H_ */
