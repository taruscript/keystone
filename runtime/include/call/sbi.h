//******************************************************************************
// Copyright (c) 2018, The Regents of the University of California (Regents).
// All Rights Reserved. See LICENSE for license details.
//------------------------------------------------------------------------------
#ifndef __SBI_H_
#define __SBI_H_

#include <stdint.h>
#include <stddef.h>

#include "sm_call.h"

void
sbi_putchar(char c);
void
sbi_set_timer(uint64_t stime_value);
uintptr_t
sbi_stop_enclave(uint64_t request);
void
sbi_exit_enclave(uint64_t retval);
uintptr_t
sbi_random();
uintptr_t
sbi_query_multimem(size_t *size);
uintptr_t
sbi_query_multimem_addr(uintptr_t *addr);
uintptr_t
sbi_attest_enclave(void* report, void* buf, uintptr_t len);
uintptr_t
sbi_get_sealing_key(uintptr_t key_struct, uintptr_t key_ident, uintptr_t len);
uintptr_t
sbi_get_ctr_snapshots(void *dest, uintptr_t dest_size, uintptr_t *out_count);
uintptr_t
sbi_get_ctr_snapshot_by_range(void *dest, uintptr_t dest_size,
                                uintptr_t range_lo, uintptr_t range_hi,
                                uintptr_t target_satp,
                                uintptr_t *out_found);
uintptr_t
sbi_get_ctr_watch_frame(void *dest, uintptr_t dest_size,
                          uintptr_t target_satp, uintptr_t slot,
                          uintptr_t *out_count);
uintptr_t
sbi_tamper_sim(void);

#endif
