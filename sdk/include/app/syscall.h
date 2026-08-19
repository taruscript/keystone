//******************************************************************************
// Copyright (c) 2018, The Regents of the University of California (Regents).
// All Rights Reserved. See LICENSE for license details.
//------------------------------------------------------------------------------
#ifndef __SYSCALL_H__
#define __SYSCALL_H__

#include <stddef.h>
#include <stdint.h>
#include "sealing.h"

#include "shared/eyrie_call.h"

#define SYSCALL(which, arg0, arg1, arg2, arg3, arg4, arg5)           \
  ({                                                                 \
    register uintptr_t a0 asm("a0") = (uintptr_t)(arg0);             \
    register uintptr_t a1 asm("a1") = (uintptr_t)(arg1);             \
    register uintptr_t a2 asm("a2") = (uintptr_t)(arg2);             \
    register uintptr_t a3 asm("a3") = (uintptr_t)(arg3);             \
    register uintptr_t a4 asm("a4") = (uintptr_t)(arg4);             \
    register uintptr_t a5 asm("a5") = (uintptr_t)(arg5);             \
    register uintptr_t a7 asm("a7") = (uintptr_t)(which);             \
    asm volatile("ecall"                                             \
                 : "+r"(a0)                                          \
                 : "r"(a1), "r"(a2), "r"(a3), "r"(a4), "r"(a5),      \
                   "r"(a7)                                           \
                 : "memory");                                        \
    a0;                                                              \
  })

#define SYSCALL_0(which) SYSCALL(which, 0, 0, 0, 0, 0, 0)
#define SYSCALL_1(which, arg0) SYSCALL(which, arg0, 0, 0, 0, 0, 0)
#define SYSCALL_2(which, arg0, arg1) SYSCALL(which, arg0, arg1, 0, 0, 0, 0)
#define SYSCALL_3(which, arg0, arg1, arg2) \
  SYSCALL(which, arg0, arg1, arg2, 0, 0, 0)
#define SYSCALL_4(which, arg0, arg1, arg2, arg3) \
  SYSCALL(which, arg0, arg1, arg2, arg3, 0, 0)
#define SYSCALL_5(which, arg0, arg1, arg2, arg3, arg4) \
  SYSCALL(which, arg0, arg1, arg2, arg3, arg4, 0)
#define SYSCALL_6(which, arg0, arg1, arg2, arg3, arg4, arg5) \
  SYSCALL(which, arg0, arg1, arg2, arg3, arg4, arg5)

int
copy_from_shared(void* dst, uintptr_t offset, size_t data_len);

int
ocall(
    unsigned long call_id, void* data, size_t data_len, void* return_buffer,
    size_t return_len);
uintptr_t
untrusted_mmap();
int
attest_enclave(void* report, void* data, size_t size);

int
get_sealing_key(
    struct sealing_key* sealing_key_struct, size_t sealing_key_struct_size,
    void* key_ident, size_t key_ident_size);

/* Phase 3-2: copy CTR snapshots from the SM-private ring into the
 * caller's buffer (must live in EPM, e.g. stack or heap inside the
 * eapp).  Returns the number of snapshots actually written; the wire
 * format is struct ctr_snapshot from shared/rop_policy.h.  One call
 * yields at most floor(runtime staging buffer / sizeof(snapshot))
 * snapshots (currently 1 per call). */
int
get_ctr_snapshots(void *dest, size_t dest_size, size_t *out_count);

/* Phase 7+8: copy a SM-ring snapshot matching the caller-supplied
 * filter.  When target_satp != 0 (Phase 8 path) only snapshots tagged
 * with that exact satp are returned; when 0, the SM falls back to a
 * heuristic range/depth filter.  Range [range_lo, range_hi) is
 * always cross-checked.  *out_found receives 0/1. */
int
get_ctr_snapshot_by_range(void *dest, size_t dest_size,
                            uintptr_t range_lo, uintptr_t range_hi,
                            size_t *out_found, uintptr_t target_satp);

/* Phase 10 multi-frame: fetch one frame from the SM's per-satp
 * preserve ring.  slot=0 is the oldest captured frame.  *out_count
 * receives the total slot count so the caller can loop 0..count-1.
 * Returns 0 on success, non-zero when slot is out of range. */
int
get_ctr_watch_frame(void *dest, size_t dest_size,
                      uintptr_t target_satp, unsigned int slot,
                      size_t *out_count);

/* Step C: ask the SM to simulate a CTR-config tamper attempt.  Available
 * only when the SM was built with KEYSTONE_DEBUG_TAMPER_SIM=1; production
 * builds return SBI_ERR_SM_NOT_IMPLEMENTED, which the caller can ignore.
 * The simulation lands a snapshot with CTR_ALERT_SCTRCTL_DRIFT in the
 * SM ring, ready to be picked up by a subsequent get_ctr_snapshots(). */
int
tamper_sim(void);

#endif /* syscall.h */
