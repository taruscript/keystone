/* SPDX-License-Identifier: BSD-2-Clause */
#include "ctr_snapshot.h"

#ifdef KEYSTONE_CTR_ENABLED

#include <sbi/riscv_asm.h>
#include <sbi/sbi_string.h>
#include <sbi/sbi_timer.h>
#include <sbi/sbi_console.h>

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

/* Preserved-alert evidence buffer.  When the SM's auto-detect (ROP_LIKELY,
 * tamper drift, etc.) trips on a snapshot we COPY that slot here, so the
 * monitor enclave can fetch it later even after the rotating ring has
 * overwritten the original slot many times -- which is the common case
 * because the trap-entry hook drives kHz-level snapshot turnover.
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

  for (i = 0; i < CTR_SNAPSHOT_MAX_ENTRIES; i++) {
    if (snapshot_read_entry(i, &slot->entries[depth])) {
      depth++;
      if (depth >= CTR_SNAPSHOT_MAX_ENTRIES) break;
    }
  }
  slot->depth = depth;

  /* Heuristic: detect ROP gadget *chains*, not just ret/call ratio.
   * Real ROP fires many RETURN entries whose source addresses cluster
   * tightly (gadgets are tens of bytes apart, often the same `ret`
   * instruction reused), which is far more distinctive than mere
   * imbalance -- normal Linux activity easily produces ret > call
   * (tail calls, deep returns), so the ratio alone false-positives
   * heavily.
   *
   * Walk the captured entries (storage order = HW write order modulo
   * one ring wrap) and count adjacent RETURNs whose source PCs are
   * within ROP_NEAR_BYTES of each other.  Reset the run on any
   * CALL.  A run of NEAR_RET_RUN or more is treated as ROP. */
  {
    enum { ROP_NEAR_BYTES = 64u, NEAR_RET_RUN = 5u };
    uint32_t r = 0, c = 0;
    uint32_t near_run = 0, max_near_run = 0;
    uint64_t prev_from = 0;
    int      have_prev_ret = 0;

    for (uint32_t k = 0; k < depth; k++) {
      uint32_t t    = slot->entries[k].type;
      uint64_t from = slot->entries[k].from;
      if (t == CTR_TYPE_RETURN) {
        r++;
        if (have_prev_ret) {
          uint64_t delta = (from >= prev_from) ? (from - prev_from)
                                                : (prev_from - from);
          if (delta < (uint64_t)ROP_NEAR_BYTES) {
            near_run++;
            if (near_run > max_near_run) max_near_run = near_run;
          } else {
            near_run = 1;     /* start a new run from this RETURN */
          }
        } else {
          near_run = 1;
        }
        prev_from = from;
        have_prev_ret = 1;
      } else if (t == CTR_TYPE_DIRECT_CALL || t == CTR_TYPE_INDIRECT_CALL) {
        c++;
        near_run = 0;
        have_prev_ret = 0;
      }
    }

    if (max_near_run >= (uint32_t)NEAR_RET_RUN)
      slot->alert_flags |= CTR_ALERT_ROP_LIKELY;

    if (slot->alert_flags & CTR_ALERT_ROP_LIKELY) {
      sbi_printf("[SM] ROP_LIKELY: near_run=%u ret=%u call=%u depth=%u satp=0x%lx slot=%u\n",
                 max_near_run, r, c, depth,
                 (unsigned long)slot->satp, s_head);
    }
  }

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
