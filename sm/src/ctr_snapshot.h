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

/* SM-private global ring depth.  Phase 10 cut this from 256 to 32:
 * the per-satp watch buffer (see ctr_snapshot.c) now retains attack
 * frames specifically for the targeted daemon, so the global ring no
 * longer needs to hold seconds of history for fallback lookup.  At
 * 32 slots the ring uses ~200 KiB instead of ~1.5 MiB, freeing BSS
 * room for a multi-frame s_watch[] ring without overlapping either
 * the sanctum region or the Linux kernel image. */
#define CTR_SNAPSHOT_RING_LEN      32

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

/* Returns the most recent alert-bearing snapshot, COPIED out of the
 * rotating ring into a stable evidence buffer at the moment the alert
 * tripped.  Survives any number of subsequent ring overwrites.  NULL
 * when the SM has never seen an alert since boot. */
const struct ctr_snapshot *ctr_snapshot_get_preserved_alert(void);

/* Phase 9/10: returns the MOST RECENT preserved snapshot for the
 * given watched satp, or NULL when nothing has been captured.  The
 * preserve ring holds the last K samples (see CTR_WATCH_RING_K in
 * ctr_snapshot.c); SM no longer applies any depth-based heuristic,
 * so the captured frame is exactly what the hardware reported at
 * the moment that watch was active.  Combine with
 * ctr_snapshot_watch_freeze() from the orchestration side to lock
 * the ring at a specific point in attack time. */
const struct ctr_snapshot *
ctr_snapshot_get_preserved_for_satp(uint64_t satp);

/* Phase 10 multi-frame attest: walk the per-satp preserve ring.
 * slot=0 is the OLDEST captured frame, slot=count-1 is the newest.
 * Use ctr_snapshot_get_preserved_count(satp) to learn how many
 * slots are filled.  Returns NULL when slot is out of range. */
const struct ctr_snapshot *
ctr_snapshot_get_preserved_slot(uint64_t satp, uint32_t slot);
uint32_t
ctr_snapshot_get_preserved_count(uint64_t satp);

/* Phase 10: explicit watch list for the per-satp preserve buffer.
 * The keystone-driver calls register() as a side effect of
 * KEYSTONE_IOC_GET_PROC_SATP so the orchestration that resolves a
 * daemon pid -> satp also tells the SM "spend the per-trap CSR loop
 * cost on this satp".  Returns 0 on success, -1 on bad input. */
int ctr_snapshot_watch_register(uint64_t satp);
int ctr_snapshot_watch_unregister(uint64_t satp);

/* Phase 10: freeze the preserved snapshot for a watched satp.  After
 * this call SM still reads CTR on traps for that satp (so the global
 * s_ring keeps moving) but stops overwriting the preserved frame --
 * whatever was last latched at freeze time stays put.  Used by the
 * orchestration to lock in evidence before busy-loop activity buries
 * the attack window.  Returns 0 on success, -1 if satp is not
 * registered. */
int ctr_snapshot_watch_freeze(uint64_t satp);

/* Register ctr_snapshot_take() as the OpenSBI per-trap hook
 * (see patches/opensbi/opensbi-keystone-ctr-mtimer-hook.patch).
 * Called once per hart from sm_init after keystone_ctr_init().  After
 * registration every M-mode trap entry drives a snapshot -- timer
 * interrupts, kernel SBI ecalls, IPIs, and exceptions all sample CTR
 * before any handler processes them. */
void ctr_snapshot_register_mtimer_hook(void);

#endif /* KEYSTONE_CTR_ENABLED */
#endif /* _CTR_SNAPSHOT_H_ */
