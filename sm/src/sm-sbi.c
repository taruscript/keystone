//******************************************************************************
// Copyright (c) 2018, The Regents of the University of California (Regents).
// All Rights Reserved. See LICENSE for license details.
//------------------------------------------------------------------------------
#include "sm-sbi.h"
#include "pmp.h"
#include "enclave.h"
#include "page.h"
#include "cpu.h"
#include "platform-hook.h"
#include "plugins/plugins.h"
#include "ctr_rop.h"        /* for KEYSTONE_CTR_ENABLED guard */
#include "ctr_snapshot.h"
#include <sbi/riscv_asm.h>
#include <sbi/sbi_console.h>

unsigned long sbi_sm_create_enclave(unsigned long* eid, uintptr_t create_args)
{
  struct keystone_sbi_create_t create_args_local;
  unsigned long ret;

  ret = copy_enclave_create_args(create_args, &create_args_local);

  if (ret)
    return ret;

  ret = create_enclave(eid, create_args_local);
  return ret;
}

unsigned long sbi_sm_destroy_enclave(unsigned long eid)
{
  unsigned long ret;
  ret = destroy_enclave((unsigned int)eid);
  return ret;
}

unsigned long sbi_sm_run_enclave(struct sbi_trap_regs *regs, unsigned long eid)
{
  regs->a0 = run_enclave(regs, (unsigned int) eid);
  regs->mepc += 4;
  sbi_trap_exit(regs);
  return 0;
}

unsigned long sbi_sm_resume_enclave(struct sbi_trap_regs *regs, unsigned long eid)
{
  unsigned long ret;
  ret = resume_enclave(regs, (unsigned int) eid);
  if (!regs->zero)
    regs->a0 = ret;
  regs->mepc += 4;

  sbi_trap_exit(regs);
  return 0;
}

unsigned long sbi_sm_exit_enclave(struct sbi_trap_regs *regs, unsigned long retval)
{
  regs->a0 = exit_enclave(regs, cpu_get_enclave_id());
  regs->a1 = retval;
  regs->mepc += 4;
  sbi_trap_exit(regs);
  return 0;
}

unsigned long sbi_sm_stop_enclave(struct sbi_trap_regs *regs, unsigned long request)
{
  regs->a0 = stop_enclave(regs, request, cpu_get_enclave_id());
  regs->mepc += 4;
  sbi_trap_exit(regs);
  return 0;
}

unsigned long sbi_sm_attest_enclave(uintptr_t report, uintptr_t data, uintptr_t size)
{
  unsigned long ret;
  ret = attest_enclave(report, data, size, cpu_get_enclave_id());
  return ret;
}

unsigned long sbi_sm_get_ctr_snapshots(uintptr_t dest, uintptr_t dest_size,
                                        unsigned long *out_count)
{
#ifdef KEYSTONE_CTR_ENABLED
  return get_ctr_snapshots(dest, dest_size, out_count, cpu_get_enclave_id());
#else
  if (out_count) *out_count = 0;
  return SBI_ERR_SM_NOT_IMPLEMENTED;
#endif
}

unsigned long sbi_sm_get_ctr_snapshot_by_range(uintptr_t dest,
                                                 uintptr_t dest_size,
                                                 uintptr_t range_lo,
                                                 uintptr_t range_hi,
                                                 uintptr_t target_satp,
                                                 unsigned long *out_found)
{
#ifdef KEYSTONE_CTR_ENABLED
  return get_ctr_snapshot_by_range(dest, dest_size, range_lo, range_hi,
                                     (uint64_t)target_satp,
                                     out_found, cpu_get_enclave_id());
#else
  if (out_found) *out_found = 0;
  return SBI_ERR_SM_NOT_IMPLEMENTED;
#endif
}

unsigned long sbi_sm_ctr_watch_register(uintptr_t satp)
{
#ifdef KEYSTONE_CTR_ENABLED
  int rc = ctr_snapshot_watch_register((uint64_t)satp);
  return (rc == 0) ? SBI_ERR_SM_ENCLAVE_SUCCESS
                    : SBI_ERR_SM_ENCLAVE_ILLEGAL_ARGUMENT;
#else
  (void)satp;
  return SBI_ERR_SM_NOT_IMPLEMENTED;
#endif
}

unsigned long sbi_sm_get_ctr_watch_frame(uintptr_t dest, uintptr_t dest_size,
                                          uintptr_t target_satp,
                                          uintptr_t slot,
                                          unsigned long *out_count)
{
#ifdef KEYSTONE_CTR_ENABLED
  return get_ctr_watch_frame(dest, dest_size, (uint64_t)target_satp,
                              (uint32_t)slot, out_count,
                              cpu_get_enclave_id());
#else
  if (out_count) *out_count = 0;
  return SBI_ERR_SM_NOT_IMPLEMENTED;
#endif
}

unsigned long sbi_sm_ctr_snapshot_freeze(uintptr_t satp)
{
#ifdef KEYSTONE_CTR_ENABLED
  int rc = ctr_snapshot_watch_freeze((uint64_t)satp);
  return (rc == 0) ? SBI_ERR_SM_ENCLAVE_SUCCESS
                    : SBI_ERR_SM_ENCLAVE_ILLEGAL_ARGUMENT;
#else
  (void)satp;
  return SBI_ERR_SM_NOT_IMPLEMENTED;
#endif
}

/* Phase 2-5 / Step C: simulate a CTR-config tamper attempt and capture the
 * resulting drift via a snapshot.  Compiled in only with
 * KEYSTONE_DEBUG_TAMPER_SIM=1 so production firmware never carries the
 * code that intentionally clobbers SCTRCTL.  The captured snapshot lands
 * in the SM-private ring with CTR_ALERT_SCTRCTL_DRIFT set, and the next
 * monitor enclave that pulls the ring will surface it through its signed
 * verdict. */
#ifndef CTRCTL_U_ENABLE
#define CTRCTL_U_ENABLE 0x1UL
#endif

unsigned long sbi_sm_tamper_sim(void)
{
#if defined(KEYSTONE_CTR_ENABLED) && defined(KEYSTONE_DEBUG_TAMPER_SIM)
  /* attacker-style write: zero out sctrctl to halt U-mode recording */
  csr_write(CSR_SCTRCTL, 0);
  /* sample now -- snapshot_check_baseline() will spot the drift */
  ctr_snapshot_take();
  /* restore the Phase-1 baseline so subsequent samples are clean */
  csr_write(CSR_SCTRCTL, CTRCTL_U_ENABLE);
  sbi_printf("[SM] TAMPER SIM: forced sctrctl=0, snapshot captured, "
             "sctrctl restored (alert flag should be set)\n");
  return 0;
#else
  return SBI_ERR_SM_NOT_IMPLEMENTED;
#endif
}

unsigned long sbi_sm_get_sealing_key(uintptr_t sealing_key, uintptr_t key_ident,
                       size_t key_ident_size)
{
  unsigned long ret;
  ret = get_sealing_key(sealing_key, key_ident, key_ident_size,
                         cpu_get_enclave_id());
  return ret;
}

unsigned long sbi_sm_random(void)
{
  return (unsigned long) platform_random();
}

unsigned long sbi_sm_call_plugin(uintptr_t plugin_id, uintptr_t call_id, uintptr_t arg0, uintptr_t arg1)
{
  unsigned long ret;
  ret = call_plugin(cpu_get_enclave_id(), plugin_id, call_id, arg0, arg1);
  return ret;
}
