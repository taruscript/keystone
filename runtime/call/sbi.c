#include "call/sbi.h"

#include "mm/vm_defs.h"

#define SBI_CALL(___ext, ___which, ___arg0, ___arg1, ___arg2)    \
  ({                                                             \
    register uintptr_t a0 __asm__("a0") = (uintptr_t)(___arg0);  \
    register uintptr_t a1 __asm__("a1") = (uintptr_t)(___arg1);  \
    register uintptr_t a2 __asm__("a2") = (uintptr_t)(___arg2);  \
    register uintptr_t a6 __asm__("a6") = (uintptr_t)(___which); \
    register uintptr_t a7 __asm__("a7") = (uintptr_t)(___ext);   \
    __asm__ volatile("ecall"                                     \
                     : "+r"(a0)                                  \
                     : "r"(a1), "r"(a2), "r"(a6), "r"(a7)        \
                     : "memory");                                \
    a0;                                                          \
  })

/* Lazy implementations until SBI is finalized */
#define SBI_CALL_0(___ext, ___which) SBI_CALL(___ext, ___which, 0, 0, 0)
#define SBI_CALL_1(___ext, ___which, ___arg0) SBI_CALL(___ext, ___which, ___arg0, 0, 0)
#define SBI_CALL_2(___ext, ___which, ___arg0, ___arg1) \
  SBI_CALL(___ext, ___which, ___arg0, ___arg1, 0)
#define SBI_CALL_3(___ext, ___which, ___arg0, ___arg1, ___arg2) \
  SBI_CALL(___ext, ___which, ___arg0, ___arg1, ___arg2)

void
sbi_putchar(char character) {
  SBI_CALL_1(SBI_CONSOLE_PUTCHAR, 0, character);
}

void
sbi_set_timer(uint64_t stime_value) {
#if __riscv_xlen == 32
  SBI_CALL_2(SBI_SET_TIMER, 0, stime_value, stime_value >> 32);
#else
  SBI_CALL_1(SBI_SET_TIMER, 0, stime_value);
#endif
}

uintptr_t
sbi_stop_enclave(uint64_t request) {
  return SBI_CALL_1(SBI_EXT_EXPERIMENTAL_KEYSTONE_ENCLAVE, SBI_SM_STOP_ENCLAVE, request);
}

void
sbi_exit_enclave(uint64_t retval) {
  SBI_CALL_1(SBI_EXT_EXPERIMENTAL_KEYSTONE_ENCLAVE, SBI_SM_EXIT_ENCLAVE, retval);
}

uintptr_t
sbi_random() {
  SBI_CALL_0(SBI_EXT_EXPERIMENTAL_KEYSTONE_ENCLAVE, SBI_SM_RANDOM);
  register uintptr_t a1 __asm__("a1");
  return a1;
}

uintptr_t
sbi_query_multimem(size_t *size) {
  return SBI_CALL_3(SBI_EXT_EXPERIMENTAL_KEYSTONE_ENCLAVE,
      SBI_SM_CALL_PLUGIN, SM_MULTIMEM_PLUGIN_ID, SM_MULTIMEM_CALL_GET_SIZE, size);
}

uintptr_t
sbi_query_multimem_addr(uintptr_t *addr) {
  return SBI_CALL_3(SBI_EXT_EXPERIMENTAL_KEYSTONE_ENCLAVE,
      SBI_SM_CALL_PLUGIN, SM_MULTIMEM_PLUGIN_ID, SM_MULTIMEM_CALL_GET_ADDR, addr);
}

uintptr_t
sbi_attest_enclave(void* report, void* buf, uintptr_t len) {
  return SBI_CALL_3(SBI_EXT_EXPERIMENTAL_KEYSTONE_ENCLAVE, SBI_SM_ATTEST_ENCLAVE, report, buf, len);
}

uintptr_t
sbi_get_sealing_key(uintptr_t key_struct, uintptr_t key_ident, uintptr_t len) {
  return SBI_CALL_3(SBI_EXT_EXPERIMENTAL_KEYSTONE_ENCLAVE, SBI_SM_GET_SEALING_KEY, key_struct, key_ident, len);
}

/* Step C: invoke the SM's tamper-simulation SBI.  Returns
 * SBI_ERR_SM_NOT_IMPLEMENTED when the SM was built without
 * KEYSTONE_DEBUG_TAMPER_SIM, in which case callers should treat the
 * call as a no-op. */
uintptr_t
sbi_tamper_sim(void) {
  return SBI_CALL_0(SBI_EXT_EXPERIMENTAL_KEYSTONE_ENCLAVE, SBI_SM_TAMPER_SIM);
}

/* Phase 3-2: ask the SM to copy snapshots into the runtime-side buffer.
 * The SBI returns the SBI_ERR_* status in a0 and the number of snapshots
 * actually written in a1; we capture both as inline-asm outputs to avoid
 * relying on register liveness between statements. */
uintptr_t
sbi_get_ctr_snapshots(void *dest, uintptr_t dest_size, uintptr_t *out_count) {
  register uintptr_t a0 __asm__("a0") = (uintptr_t)dest;
  register uintptr_t a1 __asm__("a1") = (uintptr_t)dest_size;
  register uintptr_t a6 __asm__("a6") = SBI_SM_GET_CTR_SNAPSHOTS;
  register uintptr_t a7 __asm__("a7") = SBI_EXT_EXPERIMENTAL_KEYSTONE_ENCLAVE;
  __asm__ volatile("ecall"
                   : "+r"(a0), "+r"(a1)
                   : "r"(a6), "r"(a7)
                   : "memory");
  if (out_count)
    *out_count = a1;
  return a0;
}

/* Phase 7+8: range/satp-filtered snapshot fetch.  When target_satp != 0
 * (Phase 8 path), the SM only returns a snapshot whose s->satp matches
 * exactly -- the host hands the daemon's pid->satp via ioctl and ships
 * it through OCALL_GET_BINARY_INFO.  When target_satp == 0, falls back
 * to the heuristic range filter.  Sets *out_found to 1 when a match is
 * copied, 0 otherwise. */
uintptr_t
sbi_get_ctr_snapshot_by_range(void *dest, uintptr_t dest_size,
                                uintptr_t range_lo, uintptr_t range_hi,
                                uintptr_t target_satp,
                                uintptr_t *out_found) {
  register uintptr_t a0 __asm__("a0") = (uintptr_t)dest;
  register uintptr_t a1 __asm__("a1") = (uintptr_t)dest_size;
  register uintptr_t a2 __asm__("a2") = (uintptr_t)range_lo;
  register uintptr_t a3 __asm__("a3") = (uintptr_t)range_hi;
  register uintptr_t a4 __asm__("a4") = (uintptr_t)target_satp;
  register uintptr_t a6 __asm__("a6") = SBI_SM_GET_CTR_SNAPSHOT_BY_RANGE;
  register uintptr_t a7 __asm__("a7") = SBI_EXT_EXPERIMENTAL_KEYSTONE_ENCLAVE;
  __asm__ volatile("ecall"
                   : "+r"(a0), "+r"(a1)
                   : "r"(a2), "r"(a3), "r"(a4), "r"(a6), "r"(a7)
                   : "memory");
  if (out_found)
    *out_found = a1;
  return a0;
}

/* Phase 10 multi-frame: read ring slot `slot` from the SM's per-satp
 * preserve ring.  *out_count receives the total filled-slot count so
 * the caller can stop looping after `count` reads. */
uintptr_t
sbi_get_ctr_watch_frame(void *dest, uintptr_t dest_size,
                          uintptr_t target_satp, uintptr_t slot,
                          uintptr_t *out_count) {
  register uintptr_t a0 __asm__("a0") = (uintptr_t)dest;
  register uintptr_t a1 __asm__("a1") = (uintptr_t)dest_size;
  register uintptr_t a2 __asm__("a2") = (uintptr_t)target_satp;
  register uintptr_t a3 __asm__("a3") = (uintptr_t)slot;
  register uintptr_t a6 __asm__("a6") = SBI_SM_GET_CTR_WATCH_FRAME;
  register uintptr_t a7 __asm__("a7") = SBI_EXT_EXPERIMENTAL_KEYSTONE_ENCLAVE;
  __asm__ volatile("ecall"
                   : "+r"(a0), "+r"(a1)
                   : "r"(a2), "r"(a3), "r"(a6), "r"(a7)
                   : "memory");
  if (out_count)
    *out_count = a1;
  return a0;
}
