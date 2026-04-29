/* SPDX-License-Identifier: BSD-2-Clause */
#include "ctr_snapshot.h"

#ifdef KEYSTONE_CTR_ENABLED

#include <sbi/riscv_asm.h>
#include <sbi/sbi_string.h>
#include <sbi/sbi_timer.h>

/* Phase 1 keeps S-mode out of CTR via these mstateen0 bits.  The mask
 * mirrors the constants used in thread.c's keystone_ctr_init(). */
#ifndef CSR_MSTATEEN0
#define CSR_MSTATEEN0      0x30c
#endif
#ifndef SMSTATEEN0_CTR
#define SMSTATEEN0_CTR     (1ULL << 54)
#endif
#ifndef SMSTATEEN0_SVSLCT
#define SMSTATEEN0_SVSLCT  (1ULL << 60)
#endif
#ifndef CTRCTL_U_ENABLE
#define CTRCTL_U_ENABLE    0x1UL   /* recording enabled in U-mode    */
#endif
#ifndef SCTRDEPTH_MAX
#define SCTRDEPTH_MAX      0x4UL   /* depth = 256 entries            */
#endif

#define CTR_BASELINE_MSTATEEN_MASK  (SMSTATEEN0_CTR | SMSTATEEN0_SVSLCT)

/* SM-private ring.  Lives in the SM's BSS, which sm_init() covers with
 * PMP_NO_PERM, so untrusted Linux cannot read or write these bytes.  */
static struct ctr_snapshot s_ring[CTR_SNAPSHOT_RING_LEN];
static uint32_t            s_head;
static uint32_t            s_last_alert = CTR_SNAPSHOT_NO_ALERT;

/* Preserved-alert evidence buffer.  When tamper-drift detection trips on
 * a snapshot we COPY that slot here, so the monitor enclave can fetch it
 * later even after the rotating ring has overwritten the original slot
 * many times -- which is the common case because the trap-entry hook
 * drives kHz-level snapshot turnover.
 *
 * The buffer holds the most recent alert-bearing snapshot.  Newer alerts
 * overwrite older ones; consumers see the latest evidence. */
static struct ctr_snapshot s_alert_evidence;
static int                 s_alert_evidence_valid;

/* Read one CTR entry through SISELECT/SIREG{,2,3}.  Mirrors the helper
 * in ctr_rop.c so the snapshot path stays self-contained -- the rop.c
 * helper is static and we want to keep this file independent. */
static int snapshot_read_entry(uint32_t idx, struct rop_ctr_entry *out)
{
  uintptr_t src, tgt, data;
  uintptr_t saved = csr_read(CSR_SISELECT);

  csr_write(CSR_SISELECT, CTR_ENTRIES_FIRST + idx);
  src  = csr_read(CSR_SIREG);
  tgt  = csr_read(CSR_SIREG2);
  data = csr_read(CSR_SIREG3);
  csr_write(CSR_SISELECT, saved);

  if (!(src & CTRSOURCE_VALID))
    return 0;

  out->from  = (uint64_t)(src & ~CTRSOURCE_VALID);
  out->to    = (uint64_t)(tgt & ~CTRTARGET_MISP);
  out->type  = (uint32_t)(data & CTRDATA_TYPE_MASK);
  out->flags = (tgt & CTRTARGET_MISP) ? 1u : 0u;
  return 1;
}

/* Compare live CTR config to the Phase 1 baseline and report drift via
 * CTR_ALERT_* bits.  We only observe; repair is a Phase 2-5 concern. */
static uint32_t snapshot_check_baseline(void)
{
  uint32_t flags = CTR_ALERT_NONE;

  if (csr_read(CSR_MSTATEEN0) & CTR_BASELINE_MSTATEEN_MASK)
    flags |= CTR_ALERT_MSTATEEN_DRIFT;
  if (csr_read(CSR_SCTRCTL) != CTRCTL_U_ENABLE)
    flags |= CTR_ALERT_SCTRCTL_DRIFT;
  if ((csr_read(CSR_SCTRDEPTH) & SCTRDEPTH_MASK) != SCTRDEPTH_MAX)
    flags |= CTR_ALERT_SCTRDEPTH_DRIFT;

  return flags;
}

void ctr_snapshot_take(void)
{
  struct ctr_snapshot *slot = &s_ring[s_head];
  uint32_t depth = 0;
  uint32_t i;

  /* About to overwrite this slot.  If it was the most recent alert
   * slot, invalidate the cache -- otherwise consumers would keep
   * fetching stale "alert" content long after the alert was buried. */
  if (s_head == s_last_alert)
    s_last_alert = CTR_SNAPSHOT_NO_ALERT;

  sbi_memset(slot, 0, sizeof(*slot));
  slot->mtime       = sbi_timer_value();
  slot->satp        = csr_read(CSR_SATP);
  slot->alert_flags = snapshot_check_baseline();
  /* WRPTR snapshot must come before we reset SCTRSTATUS below.
   * The verifier needs this to reorder entries[] into time order
   * (CTR is a HW ring, so storage index != arrival order). */
  slot->wrptr       = (uint32_t)(csr_read(CSR_SCTRSTATUS) & SCTRSTATUS_WRPTR_MASK);

  for (i = 0; i < CTR_SNAPSHOT_MAX_ENTRIES; i++) {
    if (snapshot_read_entry(i, &slot->entries[depth])) {
      depth++;
      if (depth >= CTR_SNAPSHOT_MAX_ENTRIES) break;
    }
  }
  slot->depth = depth;

  /* Phase 4: heuristic ROP detection (near_run >= 5 RETURNs from
   * tight source PCs) was removed.  Detection is now the verifier's
   * job -- it walks the trace against vendor-supplied CFG.  The SM's
   * remaining alert_flags surface only HW tampering of CTR config. */

  /* Reset CTRSTATUS so the next sample window starts at index 0.  We
   * don't wipe entry storage -- the HW will overwrite from the head on
   * the next branch, which is cheaper than 256 indirect writes. */
  csr_write(CSR_SCTRSTATUS, 0);

  /* Remember the slot if it tripped a drift alert so consumers can fetch
   * it even after many newer snapshots have buried it in the ring. */
  if (slot->alert_flags != CTR_ALERT_NONE) {
    s_last_alert = s_head;
    /* COPY the alert-bearing snapshot into the preserved-evidence
     * buffer.  Without this, kHz-level trap turnover wraps the ring
     * faster than the host orchestration script can drive monitor-rop
     * to read it -- the slot would be overwritten with non-alert
     * content long before the enclave query arrives. */
    sbi_memcpy(&s_alert_evidence, slot, sizeof(*slot));
    s_alert_evidence_valid = 1;
  }

  s_head = (s_head + 1u) % CTR_SNAPSHOT_RING_LEN;
}

uint32_t ctr_snapshot_last_alert(void)
{
  return s_last_alert;
}

const struct ctr_snapshot *ctr_snapshot_get_preserved_alert(void)
{
  return s_alert_evidence_valid ? &s_alert_evidence : (const struct ctr_snapshot *)0;
}

uint32_t ctr_snapshot_head(void)
{
  return s_head;
}

const struct ctr_snapshot *ctr_snapshot_get(uint32_t idx)
{
  return &s_ring[idx % CTR_SNAPSHOT_RING_LEN];
}

/* Function-pointer hook published by the OpenSBI patch
 * opensbi-keystone-ctr-mtimer-hook.patch.  When non-NULL the M-mode
 * trap handler invokes it at the entry of every trap (timer, ecall,
 * IPI, exception), giving the SM near-continuous CTR sampling. */
extern void (*keystone_ctr_on_trap)(void);

void ctr_snapshot_register_mtimer_hook(void)
{
  keystone_ctr_on_trap = ctr_snapshot_take;
}

#endif /* KEYSTONE_CTR_ENABLED */
