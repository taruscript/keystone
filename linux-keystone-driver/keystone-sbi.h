//******************************************************************************
// Copyright (c) 2018, The Regents of the University of California (Regents).
// All Rights Reserved. See LICENSE for license details.
//------------------------------------------------------------------------------
#ifndef _KEYSTONE_SBI_
#define _KEYSTONE_SBI_

#include "keystone_user.h"
#include "sm_call.h"

#include <asm/sbi.h>

struct sbiret sbi_sm_create_enclave(struct keystone_sbi_create_t* args);
struct sbiret sbi_sm_destroy_enclave(unsigned long eid);
struct sbiret sbi_sm_run_enclave(unsigned long eid);
struct sbiret sbi_sm_resume_enclave(unsigned long eid);

/* Phase 10: tell the SM to spend its per-trap CSR cost on this satp.
 * Issued by keystone_get_proc_satp() as a side effect so the orchestration
 * pipeline (host runner -> ioctl -> driver -> SBI -> SM) can register a
 * daemon's address space without an extra round-trip. */
struct sbiret sbi_sm_ctr_watch_register(unsigned long satp);

/* Phase 10: lock the SM's per-satp preserved frame in place.  After
 * this call the SM stops latching new snapshots for the watched
 * satp; whatever was captured last stays put.  The orchestration
 * uses this to stop busy-loop activity from burying the attack
 * window before monitor-rop reads the frame. */
struct sbiret sbi_sm_ctr_snapshot_freeze(unsigned long satp);

#endif
