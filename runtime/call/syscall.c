//******************************************************************************
// Copyright (c) 2018, The Regents of the University of California (Regents).
// All Rights Reserved. See LICENSE for license details.
//------------------------------------------------------------------------------
#include <stdint.h>
#include <stddef.h>
#include <sys/select.h>
#include "call/syscall.h"
#include "util/string.h"
#include "edge_call.h"
#include "uaccess.h"
#include "mm/mm.h"
#include "util/rt_util.h"

#include "call/syscall_nums.h"
#include "rop_policy.h"   /* struct ctr_snapshot for RUNTIME_SYSCALL_GET_CTR_SNAPSHOTS */

#ifdef USE_IO_SYSCALL
#include "call/io_wrap.h"
#endif /* USE_IO_SYSCALL */

#ifdef USE_LINUX_SYSCALL
#include "call/linux_wrap.h"
#endif /* USE_LINUX_SYSCALL */

#ifdef USE_NET_SYSCALL
#include "call/net_wrap.h"
#endif /* USE_NET_SYSCALL */

extern void exit_enclave(uintptr_t arg0);

/* The SM writes a full `struct report` into rt_copy_buffer_1 on attest;
 * the bounce buffer must be able to hold it (see KEYSTONE_REPORT_SIZE). */
_Static_assert(KEYSTONE_REPORT_SIZE <= sizeof(rt_copy_buffer_1),
               "rt_copy_buffer_1 too small for a signed attestation report");

uintptr_t dispatch_edgecall_syscall(struct edge_syscall* syscall_data_ptr, size_t data_len){
  int ret;

  // Syscall data should already be at the edge_call_data section
  /* For now we assume by convention that the start of the buffer is
   * the right place to put calls */
  struct edge_call* edge_call = (struct edge_call*)shared_buffer;

  edge_call->call_id = EDGECALL_SYSCALL;


  if(edge_call_setup_call(edge_call, (void*)syscall_data_ptr, data_len) != 0){
    return -1;
  }

  ret = sbi_stop_enclave(STOP_EDGE_CALL_HOST);

  if (ret != 0) {
    return -1;
  }

  if(edge_call->return_data.call_status != CALL_STATUS_OK){
    return -1;
  }

  uintptr_t return_ptr;
  size_t return_len;
  if(edge_call_ret_ptr(edge_call, &return_ptr, &return_len) != 0){
    return -1;
  }

  if(return_len < sizeof(uintptr_t)){
    return -1;
  }

  return *(uintptr_t*)return_ptr;
}

uintptr_t dispatch_edgecall_ocall( unsigned long call_id,
				   void* data, size_t data_len,
				   void* return_buffer, size_t return_len){

  uintptr_t ret;
  /* For now we assume by convention that the start of the buffer is
   * the right place to put calls */
  struct edge_call* edge_call = (struct edge_call*)shared_buffer;

  /* We encode the call id, copy the argument data into the shared
   * region, calculate the offsets to the argument data, and then
   * dispatch the ocall to host */

  edge_call->call_id = call_id;
  uintptr_t buffer_data_start = edge_call_data_ptr();

  if(data_len > (shared_buffer_size - (buffer_data_start - shared_buffer))){
    goto ocall_error;
  }
  //TODO safety check on source
  copy_from_user((void*)buffer_data_start, (void*)data, data_len);

  if(edge_call_setup_call(edge_call, (void*)buffer_data_start, data_len) != 0){
    goto ocall_error;
  }

  ret = sbi_stop_enclave(STOP_EDGE_CALL_HOST);

  if (ret != 0) {
    goto ocall_error;
  }

  if(edge_call->return_data.call_status != CALL_STATUS_OK){
    goto ocall_error;
  }

  if( return_len == 0 ){
    /* Done, no return */
    return (uintptr_t)NULL;
  }

  uintptr_t return_ptr;
  size_t ret_len_untrusted;
  if(edge_call_ret_ptr(edge_call, &return_ptr, &ret_len_untrusted) != 0){
    goto ocall_error;
  }

  /* Done, there was a return value to copy out of shared mem */
  /* TODO This is currently assuming return_len is the length, not the
     value passed in the edge_call return data. We need to somehow
     validate these. The size in the edge_call return data is larger
     almost certainly.*/
  copy_to_user(return_buffer, (void*)return_ptr, ret_len_untrusted > return_len ? return_len : ret_len_untrusted);

  return 0;

 ocall_error:
  /* TODO In the future, this should fault */
  return 1;
}

uintptr_t handle_copy_from_shared(void* dst, uintptr_t offset, size_t size){

  /* This is where we would handle cache side channels for a given
     platform */

  /* The only safety check we do is to confirm all data comes from the
   * shared region. */
  uintptr_t src_ptr;
  if(edge_call_get_ptr_from_offset(offset, size,
				   &src_ptr) != 0){
    return 1;
  }

  return copy_to_user(dst, (void*)src_ptr, size);
}

void init_edge_internals(){
  edge_call_init_internals(shared_buffer, shared_buffer_size);
}

void handle_syscall(struct encl_ctx* ctx)
{
  uintptr_t n = ctx->regs.a7;
  uintptr_t arg0 = ctx->regs.a0;
  uintptr_t arg1 = ctx->regs.a1;
  uintptr_t arg2 = ctx->regs.a2;
  uintptr_t arg3 = ctx->regs.a3;
  uintptr_t arg4 = ctx->regs.a4;
  /* arg5 carries target_satp for RUNTIME_SYSCALL_GET_CTR_SNAPSHOT_BY_RANGE
   * (Phase 8) and is read by USE_LINUX_SYSCALL paths below. */
  uintptr_t arg5 = ctx->regs.a5;
  uintptr_t ret = 0;

  ctx->regs.sepc += 4;

  switch (n) {
  case(RUNTIME_SYSCALL_EXIT):
    sbi_exit_enclave(arg0);
    break;
  case(RUNTIME_SYSCALL_OCALL):
    ret = dispatch_edgecall_ocall(arg0, (void*)arg1, arg2, (void*)arg3, arg4);
    break;
  case(RUNTIME_SYSCALL_SHAREDCOPY):
    ret = handle_copy_from_shared((void*)arg0, arg1, arg2);
    break;
  case(RUNTIME_SYSCALL_ATTEST_ENCLAVE):;
    if (arg2 > sizeof(rt_copy_buffer_2)) {
      ret = -1;
      break;
    }
    copy_from_user((void*)rt_copy_buffer_2, (void*)arg1, arg2);

    ret = sbi_attest_enclave(rt_copy_buffer_1, rt_copy_buffer_2, arg2);

    /* Copy back exactly the signed `struct report` (KEYSTONE_REPORT_SIZE
     * bytes, sm/src/enclave.h).  The SM always writes a fixed-size report
     * into rt_copy_buffer_1, so this is the correct amount regardless of
     * the signed data_len.  Every caller's report buffer must be at least
     * KEYSTONE_REPORT_SIZE.  Copying sizeof(rt_copy_buffer_1) (16 KiB)
     * instead overflowed callers whose report buffer matched the actual
     * report size rather than the runtime's bounce buffer. */
    copy_to_user((void*)arg0, (void*)rt_copy_buffer_1,
                 KEYSTONE_REPORT_SIZE);
    break;
  case(RUNTIME_SYSCALL_GET_SEALING_KEY):;
    /* Stores the key receive structure */
    uintptr_t buffer_1_pa = translate((uintptr_t) rt_copy_buffer_1);

    /* Stores the key identifier */
    uintptr_t buffer_2_pa = translate((uintptr_t) rt_copy_buffer_2);

    if (arg1 > sizeof(rt_copy_buffer_1) ||
        arg3 > sizeof(rt_copy_buffer_2)) {
      ret = -1;
      break;
    }

    copy_from_user(rt_copy_buffer_2, (void *)arg2, arg3);

    ret = sbi_get_sealing_key(buffer_1_pa, buffer_2_pa, arg3);

    if (!ret) {
      copy_to_user((void *)arg0, (void *)rt_copy_buffer_1, arg1);
    }

    /* Delete key from copy buffer */
    memset(rt_copy_buffer_1, 0x00, sizeof(rt_copy_buffer_1));

    break;

  case(RUNTIME_SYSCALL_TAMPER_SIM):;
    /* Step C: forward to the SM's tamper-simulation SBI.  No buffers,
     * no user pointers -- the call is purely a side-effect that lands
     * a tampered snapshot in the SM ring. */
    ret = sbi_tamper_sim();
    break;

  case(RUNTIME_SYSCALL_GET_CTR_SNAPSHOTS):;
    /* Phase 3-2: forward to SBI via the runtime-side staging buffer.
     * arg0 = user-space dest pointer (eapp memory)
     * arg1 = dest buffer size in bytes
     * arg2 = optional user-space pointer to receive the count
     *
     * One round-trip returns up to floor(rt_snapshot_buffer / sizeof(snap))
     * snapshots; the SM has no cursor so calling again returns the same
     * window.  Phase 3-3 will add pagination if more than one snapshot
     * per call is required. */
    {
      uintptr_t batch_count = 0;
      ret = sbi_get_ctr_snapshots(rt_snapshot_buffer,
                                    sizeof(rt_snapshot_buffer),
                                    &batch_count);
      if (!ret && batch_count > 0) {
        size_t copy_bytes = batch_count * sizeof(struct ctr_snapshot);
        if (copy_bytes > arg1)
          copy_bytes = arg1;
        copy_to_user((void *)arg0, rt_snapshot_buffer, copy_bytes);
      }
      if (arg2) {
        copy_to_user((void *)arg2, &batch_count, sizeof(batch_count));
      }
    }
    break;

  case(RUNTIME_SYSCALL_GET_CTR_SNAPSHOT_BY_RANGE):;
    /* Phase 7+8: ask the SM for a snapshot matching the caller's
     * filter.  arg5 carries target_satp (Phase 8 path: 0 disables the
     * satp filter and falls back to Phase 7 heuristic mode).
     * arg0 = user-space destination (one snapshot)
     * arg1 = destination buffer size
     * arg2 = range_lo
     * arg3 = range_hi
     * arg4 = optional user-space pointer to receive 0/1 (found)
     * arg5 = target_satp (or 0 for heuristic mode)              */
    {
      uintptr_t found = 0;
      ret = sbi_get_ctr_snapshot_by_range(rt_snapshot_buffer,
                                            sizeof(rt_snapshot_buffer),
                                            arg2, arg3, arg5, &found);
      if (!ret && found) {
        size_t copy_bytes = sizeof(struct ctr_snapshot);
        if (copy_bytes > arg1)
          copy_bytes = arg1;
        copy_to_user((void *)arg0, rt_snapshot_buffer, copy_bytes);
      }
      if (arg4) {
        copy_to_user((void *)arg4, &found, sizeof(found));
      }
    }
    break;

  case(RUNTIME_SYSCALL_GET_CTR_WATCH_FRAME):;
    /* Phase 10 multi-frame: fetch ring slot `slot` from the SM's
     * per-satp preserve ring.
     * arg0 = user-space destination (one snapshot)
     * arg1 = destination buffer size
     * arg2 = target_satp
     * arg3 = slot index (0 = oldest)
     * arg4 = optional user-space pointer to receive the total slot
     *        count so the eapp can size its loop.              */
    {
      uintptr_t count = 0;
      ret = sbi_get_ctr_watch_frame(rt_snapshot_buffer,
                                      sizeof(rt_snapshot_buffer),
                                      arg2, arg3, &count);
      if (!ret) {
        size_t copy_bytes = sizeof(struct ctr_snapshot);
        if (copy_bytes > arg1)
          copy_bytes = arg1;
        copy_to_user((void *)arg0, rt_snapshot_buffer, copy_bytes);
      }
      if (arg4) {
        copy_to_user((void *)arg4, &count, sizeof(count));
      }
    }
    break;


#ifdef USE_LINUX_SYSCALL
  case(SYS_clock_gettime):
    ret = linux_clock_gettime((__clockid_t)arg0, (struct timespec*)arg1);
    break;

  case(SYS_getrandom):
    ret = linux_getrandom((void*)arg0, (size_t)arg1, (unsigned int)arg2);
    break;

  case(SYS_rt_sigprocmask):
    ret = linux_rt_sigprocmask((int)arg0, (const sigset_t*)arg1, (sigset_t*)arg2);
    break;

  case(SYS_getpid):
    ret = linux_getpid();
    break;

  case(SYS_uname):
    ret = linux_uname((void*) arg0);
    break;

  case(SYS_rt_sigaction):
    ret = linux_RET_ZERO_wrap(n);
    break;

  case(SYS_set_tid_address):
    ret = linux_set_tid_address((int*) arg0);
    break;

  case(SYS_brk):
    ret = syscall_brk((void*) arg0);
    break;

  case(SYS_mmap):
    ret = syscall_mmap((void*) arg0, (size_t)arg1, (int)arg2,
                       (int)arg3, (int)arg4, (__off_t)arg5);
    break;

  case(SYS_munmap):
    ret = syscall_munmap((void*) arg0, (size_t)arg1);
    break;

  case(SYS_mprotect):
    ret = syscall_mprotect((void *) arg0, (size_t) arg1, (int) arg2);
    break;

  case(SYS_exit):
  case(SYS_exit_group):
    print_strace("[runtime] exit or exit_group (%lu)\r\n",n);
    sbi_exit_enclave(arg0);
    break;
#endif /* USE_LINUX_SYSCALL */

#ifdef USE_IO_SYSCALL
  case(SYS_read):
    ret = io_syscall_read((int)arg0, (void*)arg1, (size_t)arg2);
    break;
  case(SYS_write):
    ret = io_syscall_write((int)arg0, (void*)arg1, (size_t)arg2);
    break;
  case(SYS_writev):
    ret = io_syscall_writev((int)arg0, (const struct iovec*)arg1, (int)arg2);
    break;
  case(SYS_readv):
    ret = io_syscall_readv((int)arg0, (const struct iovec*)arg1, (int)arg2);
    break;
  case(SYS_openat):
    ret = io_syscall_openat((int)arg0, (char*)arg1, (int)arg2, (mode_t)arg3);
    break;
  case(SYS_unlinkat):
    ret = io_syscall_unlinkat((int)arg0, (char*)arg1, (int)arg2);
    break;
  case(SYS_fstatat):
    ret = io_syscall_fstatat((int)arg0, (char*)arg1, (struct stat*)arg2, (int)arg3);
    break;
  case(SYS_fstat): 
    ret = io_syscall_fstat((int)arg0, (struct stat*)arg1); 
    break;
  case(SYS_lseek):
    ret = io_syscall_lseek((int)arg0, (off_t)arg1, (int)arg2);
    break;
  case(SYS_ftruncate):
    ret = io_syscall_ftruncate((int)arg0, (off_t)arg1);
    break;
  case(SYS_sync):
    ret = io_syscall_sync();
    break;
  case(SYS_fsync):
    ret = io_syscall_fsync((int)arg0);
    break;
  case(SYS_close):
    ret = io_syscall_close((int)arg0);
    break;
  case(SYS_epoll_create1):
    ret = io_syscall_epoll_create((int) arg0); 
    break;
  case(SYS_epoll_ctl):
    ret = io_syscall_epoll_ctl((int) arg0, (int) arg1, (int) arg2, (uintptr_t) arg3); 
    break;
  case(SYS_epoll_pwait):
    ret = io_syscall_epoll_pwait((int) arg0, (uintptr_t) arg1, (int) arg2, (int) arg3); 
    break;
  case(SYS_fcntl): 
    ret = io_syscall_fcntl((int)arg0, (int)arg1, (uintptr_t)arg2);
    break;
  case(SYS_chdir): 
    ret = io_syscall_chdir((char *) arg0);
    break;
  case(SYS_renameat2): 
    ret = io_syscall_renameat2((int) arg0, (uintptr_t) arg1,  (int) arg2, (uintptr_t) arg3, (int) arg4);
    break;
  case(SYS_umask): 
    ret = io_syscall_umask((int) arg0);
    break;
  case(SYS_getcwd): 
    ret = io_syscall_getcwd((char *)arg0, (size_t)arg1); 
    break;
  case(SYS_pipe2):
    ret = io_syscall_pipe((int*)arg0);
    break;

#endif /* USE_IO_SYSCALL */

#ifdef USE_NET_SYSCALL
  case(SYS_socket):
    ret = io_syscall_socket((int) arg0, (int) arg1, (int) arg2); 
    break; 
  case(SYS_setsockopt):
    ret = io_syscall_setsockopt((int) arg0, (int) arg1, (int) arg2, (int *) arg3, (int) arg4); 
    break; 
  case(SYS_connect):
    ret = io_syscall_connect((int) arg0, (uintptr_t) arg1, (int) arg2);
    break;
  case (SYS_bind):
    ret = io_syscall_bind((int) arg0, (uintptr_t) arg1, (int) arg2);
    break;
  case (SYS_listen):
    ret = io_syscall_listen((int) arg0, (uintptr_t) arg1);
    break;
  case (SYS_accept):
    ret = io_syscall_accept((int) arg0, (uintptr_t) arg1, (uintptr_t) arg2);
    break;
  case(SYS_recvfrom):
    ret = io_syscall_recvfrom((int) arg0, (uintptr_t) arg1, (int) arg2, (int) arg3, (uintptr_t) arg4, (uintptr_t) arg5);
    break;
  case(SYS_sendto):
    ret = io_syscall_sendto((int) arg0, (uintptr_t) arg1, (int) arg2, (int) arg3, (uintptr_t) arg4, (int) arg5);
    break;
  case(SYS_sendfile):
    ret = io_syscall_sendfile((int) arg0, (int) arg1, (uintptr_t) arg2, (int) arg3);
    break;
  case(SYS_getpeername): 
    ret = io_syscall_getpeername((int) arg0,  (uintptr_t) arg1, (uintptr_t) arg2);
    break;
  case(SYS_getsockname): 
    ret = io_syscall_getsockname((int) arg0,  (uintptr_t) arg1, (uintptr_t) arg2);
    break;
  case(SYS_getuid): 
    ret = io_syscall_getuid(); 
    break; 
  case(SYS_pselect6): 
    ret = io_syscall_pselect((int) arg0, (uintptr_t) arg1, (uintptr_t) arg2, (uintptr_t) arg3, (uintptr_t) arg4, (uintptr_t) arg5);
    break;
#endif /* USE_NET_SYSCALL */


  case(RUNTIME_SYSCALL_UNKNOWN):
  default:
    print_strace("[runtime] syscall %ld not implemented\r\n", (unsigned long) n);
    ret = -1;
    break;
  }

  /* store the result in the stack */
  ctx->regs.a0 = ret;
  return;
}
