//******************************************************************************
// Copyright (c) 2018, The Regents of the University of California (Regents).
// All Rights Reserved. See LICENSE for license details.
//------------------------------------------------------------------------------
#include "mm/mm.h"
#include "util/rt_util.h"
#include "util/printf.h"
#include "uaccess.h"
#include "mm/vm.h"

// Statically allocated copy-buffer.  Phase 10: RT_COPY_BUFFER_PAGES (4)
// pages = 16 KiB, large enough to bounce a signed `struct report`
// (KEYSTONE_REPORT_SIZE ~= 8.5 KiB with ATTEST_DATA_MAXLEN=8192) without
// truncation through the runtime attest_enclave path.  The page count
// lives in rt_util.h; syscall.c static-asserts the report fits here.
unsigned char rt_copy_buffer_1[RISCV_PAGE_SIZE * RT_COPY_BUFFER_PAGES];
unsigned char rt_copy_buffer_2[RISCV_PAGE_SIZE * RT_COPY_BUFFER_PAGES];

/* Phase 3: dedicated buffer for ctr_snapshot transfers (~6 KiB each).
 * RISCV_PAGE_SIZE (4 KiB) is too small for one snapshot, so reserve two
 * pages to hold a single snapshot at a time.  The SDK helper paginates
 * the eapp's request through this buffer, copying one snapshot per
 * SBI round-trip. */
unsigned char rt_snapshot_buffer[RISCV_PAGE_SIZE * 2];

size_t rt_util_getrandom(void* vaddr, size_t buflen){
  size_t remaining = buflen;
  uintptr_t rnd;
  uintptr_t* next = (uintptr_t*)vaddr;
  // Get data
  while(remaining > sizeof(uintptr_t)){
    rnd = sbi_random();
    ALLOW_USER_ACCESS( *next = rnd );
    remaining -= sizeof(uintptr_t);
    next++;
  }
  // Cleanup
  if( remaining > 0 ){
    rnd = sbi_random();
    copy_to_user(next, &rnd, remaining);
  }
  size_t ret = buflen;
  return ret;
}

void rt_util_misc_fatal(){
  //Better hope we can debug it!
  sbi_exit_enclave(-1);
}

void not_implemented_fatal(struct encl_ctx* ctx){
#ifdef FATAL_DEBUG
    unsigned long addr, cause, pc;
    pc = ctx->regs.sepc;
    addr = ctx->sbadaddr;
    cause = ctx->scause;
    printf("[runtime] non-handlable interrupt/exception at 0x%lx on 0x%lx (scause: 0x%lx)\r\n", pc, addr, cause);
#endif

    // Bail to m-mode
    __asm__ volatile("csrr a0, scause\r\nli a7, 1111\r\n ecall");

    return;
}

void rt_page_fault(struct encl_ctx* ctx)
{
#ifdef FATAL_DEBUG
  unsigned long addr, cause, pc;
  pc = ctx->regs.sepc;
  addr = ctx->sbadaddr;
  cause = ctx->scause;
  printf("[runtime] page fault at 0x%lx on 0x%lx (scause: 0x%lx)\r\n", pc, addr, cause);
#endif

  sbi_exit_enclave(-1);

  /* never reach here */
  assert(false);
  return;
}

void tlb_flush(void)
{
  __asm__ volatile("fence.i\t\nsfence.vma\t\n");
}
