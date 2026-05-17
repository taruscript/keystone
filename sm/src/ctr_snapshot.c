/* SPDX-License-Identifier: BSD-2-Clause */
#include "ctr_snapshot.h"
#include "cpu.h"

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

/* Phase 10: explicit watch list + per-satp preserve buffer.
 *
 * Replaces Phase 9's "preserve any non-enclave satp" implicit policy.
 * The orchestration script registers the daemon's satp via
 * KEYSTONE_IOC_GET_PROC_SATP -> SBI_SM_CTR_WATCH_REGISTER (the ioctl
 * does the SBI as a side effect), and only then does ctr_snapshot_take
 * pay the cost of reading 256 CTR entries on traps for that satp.
 *
 * Two reasons for the explicit list:
 *
 * 1. boot-path latency.  Reading 256 CTR entries on every trap (kHz
 *    rate while the kernel is hot) costs ~1024 indirect CSR ops per
 *    trap.  When neither the calling enclave nor any watched daemon
 *    is on the hart we skip that loop entirely and just write
 *    SCTRSTATUS=0, which is essentially free.  Phase 9 ran the full
 *    loop on every trap and survived only because of the strict-`>`
 *    memcpy gate; this design removes the cost up front.
 *
 * 2. attack-frame retention.  Phase 9's deepest-wins-globally was
 *    open to interference: the FIRST depth=256 frame for any
 *    non-enclave satp won the slot, and that was usually libc init
 *    of the daemon itself (pre-attack).  An explicit list fixes the
 *    cost only to the satp(s) we genuinely want to attest, so an
 *    operator using the orchestration script gets deterministic
 *    behaviour for the daemon while everything else stays cheap.
 *
 * Slot counts:
 *   CTR_WATCH_MAX = 1 satp watchable at a time
 *   K = 1 deepest frame per satp (Phase 9 semantics, strict-`>` so
 *       same-depth busy-loop frames do not retrigger memcpy)
 *
 * Total preservation buffer: 1 * sizeof(ctr_snapshot) ~= 6 KiB.
 * Sized so the SM's BSS-induced `_fw_end` does not push OpenSBI's
 * per-hart scratch up onto the sanctum keys at 0x801ff000 (with
 * 4 harts and HART_STACK_SIZE=0x2000, hart 0's scratch sits at
 * `_fw_end + 4*0x2000 - 0x1000`; making this buffer larger walks
 * scratch up into 0x801ff000 and silently corrupts dev_public_key
 * before sm_copy_key runs). */
#define CTR_WATCH_MAX  1

struct watch_slot {
  int                 valid;          /* satp registered for watching   */
  uint64_t            satp;           /* the satp being watched         */
  int                 frame_valid;    /* a snapshot is held in `frame`  */
  struct ctr_snapshot frame;          /* deepest snapshot seen so far   */
};
static struct watch_slot s_watch[CTR_WATCH_MAX];

/* Bits [0..43] of satp -- the page-table PPN.  We compare watched
 * satps by PPN only because the driver constructs an Sv39-shaped
 * value (mode=8, asid=0) from mm->pgd while Linux actually loads the
 * page-table register in Sv48 mode with an allocated ASID.  Mode and
 * ASID bits differ but PPN uniquely identifies the page table for
 * the purposes of attestation. */
#define SATP_PPN_MASK 0xfffffffffffULL

/* Find the watch slot covering this satp's PPN, NULL if not registered. */
static struct watch_slot *watch_lookup(uint64_t satp)
{
  uint64_t ppn = satp & SATP_PPN_MASK;
  for (uint32_t i = 0; i < CTR_WATCH_MAX; i++)
    if (s_watch[i].valid && (s_watch[i].satp & SATP_PPN_MASK) == ppn)
      return &s_watch[i];
  return (struct watch_slot *)0;
}

int ctr_snapshot_watch_register(uint64_t satp)
{
  if (satp == 0)
    return -1;

  /* Already registered: idempotent. */
  if (watch_lookup(satp))
    return 0;

  /* Pick an empty slot, or evict the oldest by overwriting slot 0.
   * The orchestration only ever registers a single daemon satp at a
   * time, so CTR_WATCH_MAX=1 is sufficient. */
  for (uint32_t i = 0; i < CTR_WATCH_MAX; i++) {
    if (!s_watch[i].valid) {
      s_watch[i].valid       = 1;
      s_watch[i].satp        = satp;
      s_watch[i].frame_valid = 0;
      return 0;
    }
  }

  /* Full: rotate slot 0 to make room. */
  s_watch[0].valid       = 1;
  s_watch[0].satp        = satp;
  s_watch[0].frame_valid = 0;
  return 0;
}

int ctr_snapshot_watch_unregister(uint64_t satp)
{
  struct watch_slot *w = watch_lookup(satp);
  if (!w) return -1;
  w->valid       = 0;
  w->satp        = 0;
  w->frame_valid = 0;
  return 0;
}

/* Update the per-satp preserved frame for a watched satp. */
static void preserve_watched_snapshot(struct watch_slot *w,
                                       const struct ctr_snapshot *src)
{
  if (src->depth == 0)
    return;       /* empty trap window, ignore */

  /* Strict-greater overwrite: a daemon producing many same-depth
   * frames (busy syscall loop, CTR full) would otherwise trigger
   * a 6 KiB memcpy on every trap.  Locking in the first deepest
   * frame keeps the cost paid once per satp. */
  if (!w->frame_valid || src->depth > w->frame.depth) {
    sbi_memcpy(&w->frame, src, sizeof(*src));
    w->frame_valid = 1;
  }
}

const struct ctr_snapshot *
ctr_snapshot_get_preserved_for_satp(uint64_t satp)
{
  if (satp == 0) return (const struct ctr_snapshot *)0;
  struct watch_slot *w = watch_lookup(satp);
  if (!w || !w->frame_valid) return (const struct ctr_snapshot *)0;
  return &w->frame;
}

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
  /* Phase 10: triage on every trap.  Three reasons to do the FULL
   * snapshot path (read 256 CTR entries, fill a ring slot, run the
   * preservation logic):
   *
   *   1. enclave context — keep tracking what the eapp/runtime does
   *      so future per-enclave attestations can use it.
   *   2. tamper drift — baseline_check is cheap (3 CSRs) and we want
   *      to surface SCTRCTL/SCTRDEPTH/MSTATEEN drift wherever it
   *      happens, not just inside watched satps.
   *   3. watched satp — the orchestration explicitly registered this
   *      satp via SBI; the daemon is what the operator wants to
   *      attest, so the cost is justified.
   *
   * Every other trap (kernel running, idle hart, sshd doing its
   * thing, etc.) skips the entry-read loop entirely and just resets
   * SCTRSTATUS, keeping the SM out of the boot-critical path. */
  uint64_t cur_satp     = csr_read(CSR_SATP);
  uint32_t alert_flags  = snapshot_check_baseline();
  int      is_enclave   = cpu_is_enclave_context();
  struct watch_slot *w  = is_enclave ? (struct watch_slot *)0
                                      : watch_lookup(cur_satp);
  int      need_full    = is_enclave || w || (alert_flags != CTR_ALERT_NONE);

  if (!need_full) {
    /* Fast path: discard the current CTR window and return.  This
     * is the common case during normal Linux operation. */
    csr_write(CSR_SCTRSTATUS, 0);
    return;
  }

  /* Slow path: assemble a full snapshot. */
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
  slot->satp        = cur_satp;
  slot->alert_flags = alert_flags;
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

  /* Reset CTRSTATUS so the next sample window starts at index 0.  We
   * don't wipe entry storage -- the HW will overwrite from the head on
   * the next branch, which is cheaper than 256 indirect writes. */
  csr_write(CSR_SCTRSTATUS, 0);

  /* Remember the slot if it tripped a drift alert so consumers can fetch
   * it even after many newer snapshots have buried it in the ring. */
  if (alert_flags != CTR_ALERT_NONE) {
    s_last_alert = s_head;
    sbi_memcpy(&s_alert_evidence, slot, sizeof(*slot));
    s_alert_evidence_valid = 1;
  }

  /* Phase 10: preserve into the per-satp watch slot if this trap is
   * for a registered satp.  Strict-`>` policy is unchanged from
   * Phase 9 so a busy-loop daemon does not retrigger memcpy. */
  if (w)
    preserve_watched_snapshot(w, slot);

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
