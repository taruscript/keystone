//******************************************************************************
// Copyright (c) 2018, The Regents of the University of California (Regents).
// All Rights Reserved. See LICENSE for license details.
//------------------------------------------------------------------------------
#include "syscall.h"

/* this implementes basic system calls for the enclave */

int
ocall(
    unsigned long call_id, void* data, size_t data_len, void* return_buffer,
    size_t return_len) {
  return SYSCALL_5(RUNTIME_SYSCALL_OCALL,
      call_id, data, data_len, return_buffer, return_len);
}

int
copy_from_shared(void* dst, uintptr_t offset, size_t data_len) {
  return SYSCALL_3(RUNTIME_SYSCALL_SHAREDCOPY, dst, offset, data_len);
}

int
attest_enclave(void* report, void* data, size_t size) {
  return SYSCALL_3(RUNTIME_SYSCALL_ATTEST_ENCLAVE, report, data, size);
}

/* returns sealing key */
int
get_sealing_key(
    struct sealing_key* sealing_key_struct, size_t sealing_key_struct_size,
    void* key_ident, size_t key_ident_size) {
  return SYSCALL_4(RUNTIME_SYSCALL_GET_SEALING_KEY,
      sealing_key_struct, sealing_key_struct_size,
      key_ident, key_ident_size);
}

/* returns CTR snapshots from the SM-private ring; see syscall.h */
int
get_ctr_snapshots(void *dest, size_t dest_size, size_t *out_count) {
  return SYSCALL_3(RUNTIME_SYSCALL_GET_CTR_SNAPSHOTS,
      dest, dest_size, out_count);
}

/* see syscall.h */
int
get_ctr_snapshot_by_range(void *dest, size_t dest_size,
                            uintptr_t range_lo, uintptr_t range_hi,
                            size_t *out_found, uintptr_t target_satp) {
  return SYSCALL_6(RUNTIME_SYSCALL_GET_CTR_SNAPSHOT_BY_RANGE,
      dest, dest_size, range_lo, range_hi, out_found, target_satp);
}

/* see syscall.h */
int
get_ctr_watch_frame(void *dest, size_t dest_size,
                      uintptr_t target_satp, unsigned int slot,
                      size_t *out_count) {
  return SYSCALL_5(RUNTIME_SYSCALL_GET_CTR_WATCH_FRAME,
      dest, dest_size, target_satp, (uintptr_t)slot, out_count);
}

/* see syscall.h */
int
tamper_sim(void) {
  return SYSCALL_0(RUNTIME_SYSCALL_TAMPER_SIM);
}
