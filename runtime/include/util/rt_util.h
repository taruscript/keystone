#ifndef _RT_UTIL_H_
#define _RT_UTIL_H_

#include <stddef.h>

#include "util/regs.h"
#include "mm/vm_defs.h"

#define FATAL_DEBUG

size_t rt_util_getrandom(void* vaddr, size_t buflen);
void not_implemented_fatal(struct encl_ctx* ctx);
void rt_util_misc_fatal();
void rt_page_fault(struct encl_ctx* ctx);
void tlb_flush(void);

/* Phase 10: 4-page (16 KiB) buffers so a signed `struct report`
 * (enclave_report.data field is ATTEST_DATA_MAXLEN=8192 bytes, plus
 * hashes/signatures/sm_report = ~8.4 KiB total) fits without
 * truncation when bouncing through the runtime attest_enclave path.
 * MONITOR_FRAMES_MAX=8 in rop_policy.h is what drives this. */
#define RT_COPY_BUFFER_PAGES  4
extern unsigned char rt_copy_buffer_1[RISCV_PAGE_SIZE * RT_COPY_BUFFER_PAGES];
extern unsigned char rt_copy_buffer_2[RISCV_PAGE_SIZE * RT_COPY_BUFFER_PAGES];
extern unsigned char rt_snapshot_buffer[RISCV_PAGE_SIZE * 2];

#endif /* _RT_UTIL_H_ */
