//******************************************************************************
// Copyright (c) 2018, The Regents of the University of California (Regents).
// All Rights Reserved. See LICENSE for license details.
//------------------------------------------------------------------------------
#include <sbi/riscv_asm.h>
#include <sbi/sbi_console.h>
#include "thread.h"

#if defined(KEYSTONE_ENABLE_CTR) && __riscv_xlen == 64
#define KEYSTONE_CTR_ENABLED 1

#ifndef CSR_MSTATEEN0
#define CSR_MSTATEEN0 0x30c
#endif
#ifndef CSR_SISELECT
#define CSR_SISELECT 0x150
#endif
#ifndef CSR_SIREG
#define CSR_SIREG 0x151
#endif
#ifndef CSR_SCTRCTL
#define CSR_SCTRCTL 0x14e
#endif
#ifndef CSR_SCTRSTATUS
#define CSR_SCTRSTATUS 0x14f
#endif
#ifndef CSR_SCTRDEPTH
#define CSR_SCTRDEPTH 0x15f
#endif
#ifndef CSR_SIREG2
#define CSR_SIREG2 0x152
#endif
#ifndef CSR_SIREG3
#define CSR_SIREG3 0x153
#endif
#ifndef SMSTATEEN0_CTR
#define SMSTATEEN0_CTR (1ULL << 54)
#endif
#ifndef SMSTATEEN0_SVSLCT
#define SMSTATEEN0_SVSLCT (1ULL << 60)
#endif
#ifndef CTR_ENTRIES_FIRST
#define CTR_ENTRIES_FIRST 0x200
#endif
#ifndef CTR_ENTRIES_LAST
#define CTR_ENTRIES_LAST 0x2ff
#endif
#ifndef CTRCTL_U_ENABLE
#define CTRCTL_U_ENABLE 0x1UL  /* enable recording in U-mode */
#endif
#ifndef SCTRDEPTH_MAX
#define SCTRDEPTH_MAX   0x4UL  /* 256 entries */
#endif

/* M-mode owns CTR exclusively.
 *  - mstateen0[CTR] and mstateen0[SVSLCT] are kept cleared so S-mode
 *    (Linux) cannot read or write any CTR CSR or indirect entry.
 *  - U-mode branch recording is enabled from M-mode at the maximum
 *    buffer depth.  Called once per hart at sm_init.
 */
static inline void ctr_init_mmode_owned(void)
{
  csr_clear(CSR_MSTATEEN0, SMSTATEEN0_CTR | SMSTATEEN0_SVSLCT);
  /* Force every S-mode satp access and SFENCE.VMA through M-mode.  The
   * trap-entry hook snapshots and resets CTR before the emulated satp
   * write takes effect, so one snapshot window cannot span two distinct
   * page-table roots. */
  csr_set(CSR_MSTATUS, MSTATUS_TVM);
  csr_write(CSR_SCTRDEPTH,  SCTRDEPTH_MAX);
  csr_write(CSR_SCTRCTL,    CTRCTL_U_ENABLE);
  csr_write(CSR_SCTRSTATUS, 0);
}

static void ctr_clear_records(void)
{
  uintptr_t old_siselect = csr_read(CSR_SISELECT);
  uintptr_t entry;

  for(entry = CTR_ENTRIES_FIRST; entry <= CTR_ENTRIES_LAST; entry++)
  {
    csr_write(CSR_SISELECT, entry);
    csr_write(CSR_SIREG, 0);
    csr_write(CSR_SIREG2, 0);
    csr_write(CSR_SIREG3, 0);
  }

  csr_write(CSR_SCTRSTATUS, 0);
  csr_write(CSR_SISELECT, old_siselect);
}
#endif

void keystone_ctr_init(void)
{
#ifdef KEYSTONE_CTR_ENABLED
  ctr_init_mmode_owned();
#endif
}

void switch_vector_enclave(void){
  csr_write(mtvec, &trap_vector_enclave);
}

void switch_vector_host(void){
  csr_write(mtvec, &_trap_handler);
}

void swap_prev_mstatus(struct thread_state* thread, struct sbi_trap_regs* regs, uintptr_t current_mstatus) {
  //Time interrupts can occur in either user mode or supervisor mode
  uintptr_t mstatus_mask = MSTATUS_SIE | MSTATUS_SPIE | MSTATUS_SPP |
                            MSTATUS_MPP | MSTATUS_FS | MSTATUS_SUM |
                            MSTATUS_MXR;

  uintptr_t tmp = thread->prev_mstatus;
  thread->prev_mstatus = (current_mstatus & ~mstatus_mask) | (current_mstatus & mstatus_mask);
  regs->mstatus = (current_mstatus & ~mstatus_mask) | tmp;
}

/* Swaps the entire s-mode visible state, general registers and then csrs */
void swap_prev_state(struct thread_state* thread, struct sbi_trap_regs* regs, int return_on_resume)
{
  int i;

  uintptr_t* prev = (uintptr_t*) &thread->prev_state;
  for(i=0; i<32; i++)
  {
    /* swap state */
    uintptr_t tmp = prev[i];
    prev[i] = ((unsigned long *)regs)[i];
    ((unsigned long *)regs)[i] = tmp;
  }

  prev[0] = !return_on_resume;

  swap_prev_smode_csrs(thread);

  return;
}

/* Swaps all s-mode csrs defined in 1.10 standard */
/* TODO: Right now we are only handling the ones that our test
   platforms support. Realistically we should have these behind
   defines for extensions (ex: N extension)*/
void swap_prev_smode_csrs(struct thread_state*
thread){

  uintptr_t tmp;

#define LOCAL_SWAP_CSR(csrname) \
  tmp = thread->prev_csrs.csrname;                 \
  thread->prev_csrs.csrname = csr_read(csrname);   \
  csr_write(csrname, tmp);

#define LOCAL_SWAP_CSR_AS(fieldname, csrname) \
  tmp = thread->prev_csrs.fieldname;                 \
  thread->prev_csrs.fieldname = csr_read(csrname);   \
  csr_write(csrname, tmp);

  LOCAL_SWAP_CSR(sstatus);
  // These only exist with N extension.
  //LOCAL_SWAP_CSR(sedeleg);
  //LOCAL_SWAP_CSR(sideleg);
  LOCAL_SWAP_CSR(sie);
  LOCAL_SWAP_CSR(stvec);
  LOCAL_SWAP_CSR(scounteren);
  LOCAL_SWAP_CSR(sscratch);
  LOCAL_SWAP_CSR(sepc);
  LOCAL_SWAP_CSR(scause);
  LOCAL_SWAP_CSR_AS(sbadaddr, stval);
  LOCAL_SWAP_CSR(sip);
  LOCAL_SWAP_CSR(satp);

#ifdef KEYSTONE_CTR_ENABLED
  /* CTR is M-mode owned; no per-hart re-init or per-thread CSR swap.
   * sctrctl / sctrdepth / sctrstatus are configured once at sm_init
   * by keystone_ctr_init() and never written from S-mode.
   * The records are still cleared on enclave context switch so the
   * existing enclave-self-attestation flow (sm_ctr_rop_analyze) sees
   * only the eapp's own branches.  Phase 2 will replace this with an
   * M-mode snapshot ring for untrusted-side ROP detection. */
  ctr_clear_records();
#endif

#undef LOCAL_SWAP_CSR
#undef LOCAL_SWAP_CSR_AS
}

void swap_prev_mepc(struct thread_state* thread, struct sbi_trap_regs* regs, uintptr_t current_mepc)
{
  uintptr_t tmp = thread->prev_mepc;
  thread->prev_mepc = current_mepc;
  regs->mepc = tmp;
}


void clean_state(struct thread_state* state){
  int i;
  uintptr_t* prev = (uintptr_t*) &state->prev_state;
  for(i=1; i<32; i++)
  {
    prev[i] = 0;
  }

  state->prev_mpp = -1; // 0x800;
  clean_smode_csrs(state);
}

void clean_smode_csrs(struct thread_state* state){

  state->prev_csrs.sstatus = 0;

  // We can't read these or set these from M-mode?
  state->prev_csrs.sedeleg = 0;
  state->prev_csrs.sideleg = 0;

  state->prev_csrs.sie = 0;
  state->prev_csrs.stvec = 0;
  // For now we take whatever the OS was doing
  state->prev_csrs.scounteren = csr_read(scounteren);
  state->prev_csrs.sscratch = 0;
  state->prev_csrs.sepc = 0;
  state->prev_csrs.scause = 0;
  state->prev_csrs.sbadaddr = 0;
  state->prev_csrs.sip = 0;
  state->prev_csrs.satp = 0;

#ifdef KEYSTONE_CTR_ENABLED
  state->prev_csrs.siselect = 0;
  /* Enable U-mode branch recording so eapp execution is captured from the
   * first instruction.  CTRCTL_U_ENABLE=0x1 records user-mode control
   * transfers; SCTRDEPTH_MAX=4 selects the maximum 256-entry buffer. */
  state->prev_csrs.sctrctl   = CTRCTL_U_ENABLE;
  state->prev_csrs.sctrstatus = 0;
  state->prev_csrs.sctrdepth = SCTRDEPTH_MAX;
#endif

}
