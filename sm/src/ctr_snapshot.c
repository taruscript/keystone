/* SPDX-License-Identifier: BSD-2-Clause */
#include "ctr_snapshot.h"
#include "cpu.h"

#ifdef KEYSTONE_CTR_ENABLED

#include <sbi/riscv_asm.h>
#include <sbi/riscv_encoding.h>
#include <sbi/sbi_console.h>
#include <sbi/sbi_string.h>
#include <sbi/sbi_timer.h>
#include <sbi/sbi_trap.h>

/* Phase 10 debug: dump the FULL HW CTR ring (all 256 entries) on
 * EVERY M-mode trap, regardless of satp / fast-path / freeze state.
 *
 * Output per trap:
 *   [SM-ctr] hart<H> satp=0x<S> mt=<T> wrptr=<W> alert=0x<A> ENC|--- WATCH|----
 *     [  0] 0x<from> -> 0x<to> t<type> [misp]
 *     [  1] ...
 *     ... up to 256 valid entries
 *
 * Cost: ~5 indirect CSR reads + 1 printf per valid entry per trap.
 * At ~10 kHz busy-loop syscall rate this can flood the serial console
 * (~150 MB/s worst case) and starve QEMU; if the guest becomes
 * unresponsive, flip this back to 0 and rebuild.  The fast-path
 * skip in ctr_snapshot_take() is unconditionally bypassed while
 * this is set. */
#define CTR_FULL_DEBUG  0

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
 *   CTR_WATCH_RING_K latest frames per satp, written round-robin.
 *       No depth heuristic (the Phase 9 deepest-wins policy is retired):
 *       the SM stores the last K samples it saw for the watched satp and
 *       lets the verifier sift through them.  ctr_snapshot_watch_freeze()
 *       halts the round-robin so the K frames latched at freeze time
 *       stay put.
 *
 * Total preservation buffer: CTR_WATCH_RING_K * sizeof(ctr_snapshot)
 * ~= 24 KiB per watched satp.  BSS budget is bounded above by the
 * kernel image at 0x80200000 (OpenSBI per-hart scratch reaches
 * `_fw_end + 4*0x2000`); the opensbi-keystone-pre-scratch-save patch
 * frees us from the sanctum collision, and shrinking
 * CTR_SNAPSHOT_RING_LEN from 256 to 32 frees ~1.36 MiB which is
 * where the K=4 ring (and headroom for K up to ~50) comes from. */
#define CTR_WATCH_MAX      1
/* K=8: keeps the s_watch buffer compact (8 * sizeof(ctr_snapshot_64ent)
 * ~= 12 KiB) while still covering enough busy-loop trap window for the
 * UDP-triggered freeze (running within ~ms of the exploit) to retain
 * the post-attack sample.  Larger K saturated QEMU during the unfrozen
 * window; the per-trap slow-path cost in the SM scales with
 * CTR_SNAPSHOT_MAX_ENTRIES (now 64) not K, but K affects the eapp
 * fetch loop and report size which compound the host-side delay. */
#define CTR_WATCH_RING_K   8

struct watch_slot {
  int                 valid;          /* satp registered for watching      */
  uint64_t            satp;           /* the satp being watched            */
  int                 frozen;         /* skip further latching (freeze SBI) */
  uint32_t            ring_head;      /* next slot to write (mod RING_K)   */
  uint32_t            ring_count;     /* slots written so far (capped at K)*/
  struct ctr_snapshot ring[CTR_WATCH_RING_K];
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
      s_watch[i].valid      = 1;
      s_watch[i].satp       = satp;
      s_watch[i].frozen     = 0;
      s_watch[i].ring_head  = 0;
      s_watch[i].ring_count = 0;
      return 0;
    }
  }

  /* Full: rotate slot 0 to make room. */
  s_watch[0].valid      = 1;
  s_watch[0].satp       = satp;
  s_watch[0].frozen     = 0;
  s_watch[0].ring_head  = 0;
  s_watch[0].ring_count = 0;
  return 0;
}

int ctr_snapshot_watch_unregister(uint64_t satp)
{
  struct watch_slot *w = watch_lookup(satp);
  if (!w) return -1;
  w->valid      = 0;
  w->satp       = 0;
  w->frozen     = 0;
  w->ring_head  = 0;
  w->ring_count = 0;
  return 0;
}

int ctr_snapshot_watch_freeze(uint64_t satp)
{
  struct watch_slot *w = watch_lookup(satp);
  if (!w) return -1;
  w->frozen = 1;
  return 0;
}

/* Update the per-satp preserved ring for a watched satp.  Round-robin
 * always-overwrite: the latest sample lands at ring[ring_head], which
 * advances mod CTR_WATCH_RING_K.  No depth heuristic.  When frozen
 * (ctr_snapshot_watch_freeze) the ring is locked: whatever K frames
 * were latched at freeze time stay put. */
static void preserve_watched_snapshot(struct watch_slot *w,
                                       const struct ctr_snapshot *src)
{
  if (src->depth == 0)
    return;       /* empty trap window, ignore */
  if (w->frozen)
    return;       /* ring locked by SBI_SM_CTR_SNAPSHOT_FREEZE */

  sbi_memcpy(&w->ring[w->ring_head], src, sizeof(*src));
  w->ring_head = (w->ring_head + 1u) % CTR_WATCH_RING_K;
  if (w->ring_count < CTR_WATCH_RING_K)
    w->ring_count++;
}

const struct ctr_snapshot *
ctr_snapshot_get_preserved_for_satp(uint64_t satp)
{
  if (satp == 0) return (const struct ctr_snapshot *)0;
  struct watch_slot *w = watch_lookup(satp);
  if (!w || w->ring_count == 0) return (const struct ctr_snapshot *)0;
  /* Backwards-compatible single-frame API: return the most recent
   * ring entry (the slot just before ring_head, mod RING_K).  Phase
   * 10 verifiers that want all K frames use
   * ctr_snapshot_get_preserved_slot() instead. */
  uint32_t newest = (w->ring_head + CTR_WATCH_RING_K - 1u) % CTR_WATCH_RING_K;
  return &w->ring[newest];
}

/* Return ring slot `slot` (0..ring_count-1) where slot 0 is the
 * OLDEST captured frame and slot ring_count-1 is the most recent.
 * NULL if `slot` is beyond what's currently latched.  Used by the
 * Phase 10 multi-frame attest path: the eapp walks 0..ring_count-1
 * and packs each into the report so the verifier can CFG-check the
 * full window the SM observed under this satp. */
const struct ctr_snapshot *
ctr_snapshot_get_preserved_slot(uint64_t satp, uint32_t slot)
{
  if (satp == 0) return (const struct ctr_snapshot *)0;
  struct watch_slot *w = watch_lookup(satp);
  if (!w || slot >= w->ring_count) return (const struct ctr_snapshot *)0;
  /* When the ring has wrapped, ring_head is the position of the
   * OLDEST slot.  When still filling (ring_count < K), oldest is at
   * index 0 of the array. */
  uint32_t oldest = (w->ring_count == CTR_WATCH_RING_K) ? w->ring_head : 0u;
  uint32_t idx    = (oldest + slot) % CTR_WATCH_RING_K;
  return &w->ring[idx];
}

uint32_t ctr_snapshot_get_preserved_count(uint64_t satp)
{
  if (satp == 0) return 0;
  struct watch_slot *w = watch_lookup(satp);
  if (!w) return 0;
  return w->ring_count;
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
  if (!(csr_read(CSR_MSTATUS) & MSTATUS_TVM))
    flags |= CTR_ALERT_TVM_DRIFT;
  if (csr_read(CSR_SCTRCTL) != CTRCTL_U_ENABLE)
    flags |= CTR_ALERT_SCTRCTL_DRIFT;
  if ((csr_read(CSR_SCTRDEPTH) & SCTRDEPTH_MASK) != SCTRDEPTH_MAX)
    flags |= CTR_ALERT_SCTRDEPTH_DRIFT;

  return flags;
}

#if CTR_FULL_DEBUG
/* Walk all 256 HW CTR ring slots and printf each valid entry.  Does
 * NOT touch SCTRSTATUS or any SM-side ring -- pure observation.
 * Called once per trap from ctr_snapshot_take() while CTR_FULL_DEBUG
 * is enabled. */
static void ctr_debug_dump_all(uint64_t satp, uint64_t mtime, uint32_t wrptr,
                                uint32_t alert_flags, int is_enclave, int watched)
{
  sbi_printf("[SM-ctr] hart%u satp=0x%lx mt=%lu wrptr=%u alert=0x%x %s %s\n",
             (unsigned int)current_hartid(),
             (unsigned long)satp, (unsigned long)mtime, wrptr, alert_flags,
             is_enclave ? "ENC" : "---",
             watched   ? "WATCH" : "----");
  for (uint32_t i = 0; i < 256; i++) {
    struct rop_ctr_entry e;
    if (snapshot_read_entry(i, &e))
      sbi_printf("  [%3u] 0x%lx -> 0x%lx t%u%s\n",
                 i, (unsigned long)e.from, (unsigned long)e.to,
                 e.type, e.flags ? " misp" : "");
  }
}
#endif

/* Phase C (#7): guaranteed sampling floor.  The per-trap hook already
 * samples on every M-mode trap, but a malicious S-mode could suppress
 * timer interrupts (tickless + no syscalls) to open a blind window in
 * which an attack executes unobserved.  While a target is being watched,
 * clamp the machine-timer deadline so a timer interrupt -- and therefore
 * a snapshot -- always fires within CTR_SAMPLE_FLOOR_TICKS, regardless of
 * what S-mode requested.  We only pull the deadline IN (never push it
 * out), so Linux's own timer is never lost: it just receives an early,
 * spurious timer interrupt and re-arms.
 *
 * QEMU virt ACLINT MTIMER layout (sstc=false in this config, so the timer
 * is the CLINT rather than stimecmp): mtimecmp[hart] at 0x2004000+8*hart.
 * This address is platform-specific to the prototype's QEMU target. */
#define CTR_SAMPLE_FLOOR_TICKS 100000ULL   /* ~10 ms at the 10 MHz QEMU mtime */

/* Registered as OpenSBI's keystone_ctr_timer_clamp (see the
 * opensbi-keystone-ctr-timer-clamp patch): while a target is actively
 * watched, clamp every timer deadline the firmware arms to at most
 * now+floor, so a machine-timer interrupt -- and therefore a CTR snapshot
 * -- always fires within the floor even if S-mode requests a far-future
 * timer and then runs tickless.  Returns next_event unchanged when
 * nothing is being watched, so normal operation is untouched. */
static unsigned long long ctr_timer_clamp(unsigned long long next_event)
{
  for (uint32_t i = 0; i < CTR_WATCH_MAX; i++) {
    if (s_watch[i].valid && !s_watch[i].frozen) {
      unsigned long long floor =
          (unsigned long long)sbi_timer_value() + CTR_SAMPLE_FLOOR_TICKS;
      return (next_event > floor) ? floor : next_event;
    }
  }
  return next_event;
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
  /* Phase 10: once the watch is frozen, the preserve ring is locked
   * and nothing will look at the current sample, so reading 256 CTR
   * entries on every trap is pure overhead.  Drop straight to the
   * fast path -- this keeps the busy-loop syscall rate (~10 kHz)
   * from saturating QEMU when the watch is registered for the
   * daemon. */
  int      watch_active = (w && !w->frozen);
  int      need_full    = is_enclave || watch_active
                          || (alert_flags != CTR_ALERT_NONE);

#if CTR_FULL_DEBUG
  /* Debug: dump the full 256-entry HW ring on EVERY trap, before any
   * SCTRSTATUS reset, regardless of fast/slow path.  Read wrptr here
   * (not in the slow-path block below) so the dump always has it. */
  {
    uint32_t debug_wrptr = (uint32_t)(csr_read(CSR_SCTRSTATUS)
                                       & SCTRSTATUS_WRPTR_MASK);
    ctr_debug_dump_all(cur_satp, sbi_timer_value(), debug_wrptr,
                        alert_flags, is_enclave, watch_active);
  }
  /* Force the slow path while debugging so the SM-side ring and the
   * preserve buffer keep recording too -- otherwise the orchestration
   * sees nothing at attest time. */
  need_full = 1;
#endif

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

  /* Only the entries written since the last SCTRSTATUS reset belong to
   * THIS trap window.  Resetting SCTRSTATUS rewinds WRPTR to 0 but does
   * NOT clear the 256-deep ring, so slots at/after WRPTR still hold stale
   * branches from an earlier window -- often another process (its satp
   * differs from the one we record here).  Reading a fixed
   * CTR_SNAPSHOT_MAX_ENTRIES pulled that cross-process pollution into the
   * snapshot; under the Phase C sampling floor it was catastrophic --
   * the frequent forced samples make each window tiny, so nearly every
   * fixed-size read was dominated by stale entries and the watched
   * process's own (attack) branches were evicted from the preserve ring.
   * Cap the read at the window size (WRPTR has not wrapped the ring while
   * it is < the 256-deep ring), so a snapshot contains only the branches
   * that actually executed in this single-process window. */
  uint32_t window = slot->wrptr;
  if (window > CTR_SNAPSHOT_MAX_ENTRIES)
    window = CTR_SNAPSHOT_MAX_ENTRIES;
  for (i = 0; i < window; i++) {
    if (snapshot_read_entry(i, &slot->entries[depth]))
      depth++;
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

  /* Phase 10: preserve into the per-satp watch slot if this trap is for
   * a registered satp.  Round-robin always-overwrite (no depth gate): the
   * slot keeps the last CTR_WATCH_RING_K samples for the watched satp;
   * ctr_snapshot_watch_freeze() locks the ring at attack time. */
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
extern unsigned long long (*keystone_ctr_timer_clamp)(unsigned long long);
extern int (*keystone_ctr_tvm_emulate)(unsigned long,
                                       struct sbi_trap_regs *);

/* Return zero when a TVM-trapped instruction was handled, non-zero to
 * leave it to OpenSBI's normal illegal-instruction path. */
static int ctr_tvm_emulate(unsigned long insn, struct sbi_trap_regs *regs)
{
  unsigned long prev_mode =
      (regs->mstatus & MSTATUS_MPP) >> MSTATUS_MPP_SHIFT;

  if (prev_mode != PRV_S)
    return -1;

  /* CSR access encoding: csr[31:20], rs1/zimm[19:15], funct3[14:12],
   * rd[11:7], SYSTEM opcode 0x73. */
  if ((insn & 0x7fUL) == 0x73UL && ((insn >> 12) & 0x7UL) != 0) {
    unsigned long csr_num = insn >> 20;
    unsigned long funct3 = (insn >> 12) & 0x7UL;
    unsigned long rs1_num = (insn >> 15) & 0x1fUL;
    unsigned long rd_num = (insn >> 7) & 0x1fUL;
    unsigned long old_satp;
    unsigned long operand;
    unsigned long new_satp;
    int do_write;

    if (csr_num != CSR_SATP)
      return -1;

    old_satp = csr_read(CSR_SATP);
    operand = (funct3 >= 5) ? rs1_num : ((unsigned long *)regs)[rs1_num];
    new_satp = old_satp;
    do_write = 0;

    switch (funct3) {
      case 1: /* CSRRW */
      case 5: /* CSRRWI */
        new_satp = operand;
        do_write = 1;
        break;
      case 2: /* CSRRS */
      case 6: /* CSRRSI */
        new_satp = old_satp | operand;
        do_write = (rs1_num != 0);
        break;
      case 3: /* CSRRC */
      case 7: /* CSRRCI */
        new_satp = old_satp & ~operand;
        do_write = (rs1_num != 0);
        break;
      default:
        return -1;
    }

    if (rd_num != 0)
      ((unsigned long *)regs)[rd_num] = old_satp;
    if (do_write)
      csr_write(CSR_SATP, new_satp);
    regs->mepc += 4;
    return 0;
  }

  /* SFENCE.VMA has fixed funct7/opcode/funct3/rd and variable rs1/rs2.
   * Execute the exact requested local invalidation in M-mode. */
  if ((insn & 0xfe007fffUL) == 0x12000073UL) {
    unsigned long rs1_num = (insn >> 15) & 0x1fUL;
    unsigned long rs2_num = (insn >> 20) & 0x1fUL;
    unsigned long addr = ((unsigned long *)regs)[rs1_num];
    unsigned long asid = ((unsigned long *)regs)[rs2_num];

    __asm__ __volatile__("sfence.vma %0, %1"
                         : : "r"(addr), "r"(asid) : "memory");
    regs->mepc += 4;
    return 0;
  }

  return -1;
}

void ctr_snapshot_register_mtimer_hook(void)
{
  keystone_ctr_on_trap = ctr_snapshot_take;
  /* Phase C (#7): clamp firmware timer deadlines to the sampling floor
   * whenever a target is watched, so S-mode cannot open a blind window. */
  keystone_ctr_timer_clamp = ctr_timer_clamp;
  keystone_ctr_tvm_emulate = ctr_tvm_emulate;
}

#endif /* KEYSTONE_CTR_ENABLED */
