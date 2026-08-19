//******************************************************************************
// Copyright (c) 2018, The Regents of the University of California (Regents).
// All Rights Reserved. See LICENSE for license details.
//------------------------------------------------------------------------------
#ifndef _KEYSTONE_USER_H_
#define _KEYSTONE_USER_H_

#include <linux/ioctl.h>
#include <linux/types.h>

#include "sm_call.h"

// Linux generic TEE subsystem magic defined in <linux/tee.h>
#define KEYSTONE_IOC_MAGIC 0xa4

// ioctl definition
#define KEYSTONE_IOC_CREATE_ENCLAVE \
  _IOR(KEYSTONE_IOC_MAGIC, 0x00, struct keystone_ioctl_create_enclave)
#define KEYSTONE_IOC_DESTROY_ENCLAVE \
  _IOW(KEYSTONE_IOC_MAGIC, 0x01, struct keystone_ioctl_create_enclave)
#define KEYSTONE_IOC_RUN_ENCLAVE \
  _IOR(KEYSTONE_IOC_MAGIC, 0x04, struct keystone_ioctl_run_enclave)
#define KEYSTONE_IOC_RESUME_ENCLAVE \
  _IOR(KEYSTONE_IOC_MAGIC, 0x05, struct keystone_ioctl_run_enclave)
#define KEYSTONE_IOC_FINALIZE_ENCLAVE \
  _IOR(KEYSTONE_IOC_MAGIC, 0x06, struct keystone_ioctl_create_enclave)
#define KEYSTONE_IOC_UTM_INIT \
  _IOR(KEYSTONE_IOC_MAGIC, 0x07, struct keystone_ioctl_create_enclave)
/* Phase 8: resolve a userspace pid to its Linux satp value so the
 * monitor host can ask the SM for snapshots tagged with that exact
 * page table.  pid -> satp must run in kernel context because S-mode
 * CSRs are not visible to U-mode. */
#define KEYSTONE_IOC_GET_PROC_SATP \
  _IOWR(KEYSTONE_IOC_MAGIC, 0x10, struct keystone_ioctl_get_proc_satp)
/* Phase 10: freeze the SM's per-satp preserved frame for the watched
 * process so subsequent traps don't overwrite it.  Orchestration
 * calls this right after sending the exploit, before busy-loop
 * activity in the daemon buries the attack window. */
#define KEYSTONE_IOC_FREEZE_PROC_SATP \
  _IOW(KEYSTONE_IOC_MAGIC, 0x11, struct keystone_ioctl_get_proc_satp)

#define RT_NOEXEC 0
#define USER_NOEXEC 1
#define RT_FULL 2
#define USER_FULL 3
#define UTM_FULL 4

struct keystone_ioctl_create_enclave {
  uintptr_t eid;

  // host -> driver
  uintptr_t min_pages; // create
  uintptr_t utm_size; // utm_init

  // host -> driver // finalize
  uintptr_t runtime_paddr;
  uintptr_t user_paddr;
  uintptr_t free_paddr;
  uintptr_t free_requested;

  // driver -> host
  uintptr_t epm_paddr;
  uintptr_t epm_size;
  uintptr_t utm_paddr;
};

struct keystone_ioctl_run_enclave {
  uintptr_t eid;
  uintptr_t error;
  uintptr_t value;
};

/* Phase 8 */
struct keystone_ioctl_get_proc_satp {
  __u32 pid;          /* IN  */
  __u32 reserved;
  __u64 satp;         /* OUT, 0 on resolution failure */
};

#endif
