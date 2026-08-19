//******************************************************************************
// Copyright (c) 2018, The Regents of the University of California (Regents).
// All Rights Reserved. See LICENSE for license details.
//------------------------------------------------------------------------------
#include "enclave.h"
#include "mprv.h"
#include "pmp.h"
#include "page.h"
#include "cpu.h"
#include "platform-hook.h"
#include "ctr_rop.h"
#include "ctr_snapshot.h"
#include "target_measure.h"
#include <sbi/sbi_string.h>
#include <sbi/riscv_asm.h>
#include <sbi/riscv_locks.h>
#include <sbi/sbi_console.h>

struct enclave enclaves[ENCL_MAX];

// Enclave IDs are unsigned ints, so we do not need to check if eid is
// greater than or equal to 0
#define ENCLAVE_EXISTS(eid) (eid < ENCL_MAX && enclaves[eid].state >= 0)

static spinlock_t encl_lock = SPIN_LOCK_INITIALIZER;

extern void save_host_regs(void);
extern void restore_host_regs(void);
extern byte dev_public_key[PUBLIC_KEY_SIZE];

/****************************
 *
 * Enclave utility functions
 * Internal use by SBI calls
 *
 ****************************/

/* Internal function containing the core of the context switching
 * code to the enclave.
 *
 * Used by resume_enclave and run_enclave.
 *
 * Expects that eid has already been valided, and it is OK to run this enclave
*/
static inline void context_switch_to_enclave(struct sbi_trap_regs* regs,
                                                enclave_id eid,
                                                int load_parameters){
  /* save host context */
  swap_prev_state(&enclaves[eid].threads[0], regs, 1);
  swap_prev_mepc(&enclaves[eid].threads[0], regs, regs->mepc);
  swap_prev_mstatus(&enclaves[eid].threads[0], regs, regs->mstatus);
  uintptr_t interrupts = 0;
  csr_write(mideleg, interrupts);

  if(load_parameters) {
    // passing parameters for a first run
    regs->mepc = (uintptr_t) enclaves[eid].params.dram_base - 4; // regs->mepc will be +4 before sbi_ecall_handler return
    regs->mstatus = (1 << MSTATUS_MPP_SHIFT);
    // $a1: (PA) DRAM base,
    regs->a1 = (uintptr_t) enclaves[eid].params.dram_base;
    // $a2: DRAM size,
    regs->a2 = (uintptr_t) enclaves[eid].params.dram_size;
    // $a3: (PA) kernel location,
    regs->a3 = (uintptr_t) enclaves[eid].params.runtime_base;
    // $a4: (PA) user location,
    regs->a4 = (uintptr_t) enclaves[eid].params.user_base;
    // $a5: (PA) freemem location,
    regs->a5 = (uintptr_t) enclaves[eid].params.free_base;
    // $a6: (PA) utm base,
    regs->a6 = (uintptr_t) enclaves[eid].params.untrusted_base;
    // $a7: utm size
    regs->a7 = (uintptr_t) enclaves[eid].params.untrusted_size;

    // enclave will only have physical addresses in the first run
    csr_write(satp, 0);
  }
  /* TVM is an M-mode CFA invariant, not host state.  Apply it after the
   * first-run mstatus initialization above, which replaces the whole saved
   * value. */
  regs->mstatus |= MSTATUS_TVM;

  switch_vector_enclave();

  // set PMP
  osm_pmp_set(PMP_NO_PERM);
  int memid;
  for(memid=0; memid < ENCLAVE_REGIONS_MAX; memid++) {
    if(enclaves[eid].regions[memid].type != REGION_INVALID) {
      pmp_set_keystone(enclaves[eid].regions[memid].pmp_rid, PMP_ALL_PERM);
    }
  }

  // Setup any platform specific defenses
  platform_switch_to_enclave(&(enclaves[eid]));
  cpu_enter_enclave_context(eid);
}

static inline void context_switch_to_host(struct sbi_trap_regs *regs,
    enclave_id eid,
    int return_on_resume){

  // set PMP
  int memid;
  for(memid=0; memid < ENCLAVE_REGIONS_MAX; memid++) {
    if(enclaves[eid].regions[memid].type != REGION_INVALID) {
      pmp_set_keystone(enclaves[eid].regions[memid].pmp_rid, PMP_NO_PERM);
    }
  }
  osm_pmp_set(PMP_ALL_PERM);

  uintptr_t interrupts = MIP_SSIP | MIP_STIP | MIP_SEIP;
  csr_write(mideleg, interrupts);

  /* restore host context */
  swap_prev_state(&enclaves[eid].threads[0], regs, return_on_resume);
  swap_prev_mepc(&enclaves[eid].threads[0], regs, regs->mepc);
  swap_prev_mstatus(&enclaves[eid].threads[0], regs, regs->mstatus);
  regs->mstatus |= MSTATUS_TVM;

  switch_vector_host();

  uintptr_t pending = csr_read(mip);

  if (pending & MIP_MTIP) {
    csr_clear(mip, MIP_MTIP);
    csr_set(mip, MIP_STIP);
  }
  if (pending & MIP_MSIP) {
    csr_clear(mip, MIP_MSIP);
    csr_set(mip, MIP_SSIP);
  }
  if (pending & MIP_MEIP) {
    csr_clear(mip, MIP_MEIP);
    csr_set(mip, MIP_SEIP);
  }

  // Reconfigure platform specific defenses
  platform_switch_from_enclave(&(enclaves[eid]));

  cpu_exit_enclave_context();

  return;
}


// TODO: This function is externally used.
// refactoring needed
/*
 * Init all metadata as needed for keeping track of enclaves
 * Called once by the SM on startup
 */
void enclave_init_metadata(void){
  enclave_id eid;
  int i=0;

  /* Assumes eids are incrementing values, which they are for now */
  for(eid=0; eid < ENCL_MAX; eid++){
    enclaves[eid].state = INVALID;

    // Clear out regions
    for(i=0; i < ENCLAVE_REGIONS_MAX; i++){
      enclaves[eid].regions[i].type = REGION_INVALID;
    }
    /* Fire all platform specific init for each enclave */
    platform_init_enclave(&(enclaves[eid]));
  }

}

static unsigned long clean_enclave_memory(uintptr_t utbase, uintptr_t utsize)
{

  // This function is quite temporary. See issue #38

  // Zero out the untrusted memory region, since it may be in
  // indeterminate state.
  sbi_memset((void*)utbase, 0, utsize);

  return SBI_ERR_SM_ENCLAVE_SUCCESS;
}

static unsigned long encl_alloc_eid(enclave_id* _eid)
{
  enclave_id eid;

  spin_lock(&encl_lock);

  for(eid=0; eid<ENCL_MAX; eid++)
  {
    if(enclaves[eid].state == INVALID){
      break;
    }
  }
  if(eid != ENCL_MAX)
    enclaves[eid].state = ALLOCATED;

  spin_unlock(&encl_lock);

  if(eid != ENCL_MAX){
    *_eid = eid;
    return SBI_ERR_SM_ENCLAVE_SUCCESS;
  }
  else{
    return SBI_ERR_SM_ENCLAVE_NO_FREE_RESOURCE;
  }
}

static unsigned long encl_free_eid(enclave_id eid)
{
  spin_lock(&encl_lock);
  enclaves[eid].state = INVALID;
  spin_unlock(&encl_lock);
  return SBI_ERR_SM_ENCLAVE_SUCCESS;
}

int get_enclave_region_index(enclave_id eid, enum enclave_region_type type){
  size_t i;
  for(i = 0;i < ENCLAVE_REGIONS_MAX; i++){
    if(enclaves[eid].regions[i].type == type){
      return i;
    }
  }
  // No such region for this enclave
  return -1;
}

uintptr_t get_enclave_region_size(enclave_id eid, int memid)
{
  if (0 <= memid && memid < ENCLAVE_REGIONS_MAX)
    return pmp_region_get_size(enclaves[eid].regions[memid].pmp_rid);

  return 0;
}

uintptr_t get_enclave_region_base(enclave_id eid, int memid)
{
  if (0 <= memid && memid < ENCLAVE_REGIONS_MAX)
    return pmp_region_get_addr(enclaves[eid].regions[memid].pmp_rid);

  return 0;
}

// TODO: This function is externally used by sm-sbi.c.
// Change it to be internal (remove from the enclave.h and make static)
/* Internal function enforcing a copy source is from the untrusted world.
 * Does NOT do verification of dest, assumes caller knows what that is.
 * Dest should be inside the SM memory.
 */
unsigned long copy_enclave_create_args(uintptr_t src, struct keystone_sbi_create_t* dest){

  int region_overlap = copy_to_sm(dest, src, sizeof(struct keystone_sbi_create_t));

  if (region_overlap)
    return SBI_ERR_SM_ENCLAVE_REGION_OVERLAPS;
  else
    return SBI_ERR_SM_ENCLAVE_SUCCESS;
}

/* copies data from enclave, source must be inside EPM */
static unsigned long copy_enclave_data(struct enclave* enclave,
                                          void* dest, uintptr_t source, size_t size) {

  int illegal = copy_to_sm(dest, source, size);

  if(illegal)
    return SBI_ERR_SM_ENCLAVE_ILLEGAL_ARGUMENT;
  else
    return SBI_ERR_SM_ENCLAVE_SUCCESS;
}

/* copies data into enclave, destination must be inside EPM */
static unsigned long copy_enclave_report(struct enclave* enclave,
                                            uintptr_t dest, struct report* source) {

  int illegal = copy_from_sm(dest, source, sizeof(struct report));

  if(illegal)
    return SBI_ERR_SM_ENCLAVE_ILLEGAL_ARGUMENT;
  else
    return SBI_ERR_SM_ENCLAVE_SUCCESS;
}

static int is_create_args_valid(struct keystone_sbi_create_t* args)
{
  uintptr_t epm_start, epm_end;

  /* printm("[create args info]: \r\n\tepm_addr: %llx\r\n\tepmsize: %llx\r\n\tutm_addr: %llx\r\n\tutmsize: %llx\r\n\truntime_addr: %llx\r\n\tuser_addr: %llx\r\n\tfree_addr: %llx\r\n", */
  /*        args->epm_region.paddr, */
  /*        args->epm_region.size, */
  /*        args->utm_region.paddr, */
  /*        args->utm_region.size, */
  /*        args->runtime_paddr, */
  /*        args->user_paddr, */
  /*        args->free_paddr); */

  // check if physical addresses are valid
  if (args->epm_region.size <= 0)
    return 0;

  // check if overflow
  if (args->epm_region.paddr >=
      args->epm_region.paddr + args->epm_region.size)
    return 0;
  if (args->utm_region.paddr >=
      args->utm_region.paddr + args->utm_region.size)
    return 0;

  epm_start = args->epm_region.paddr;
  epm_end = args->epm_region.paddr + args->epm_region.size;

  // check if physical addresses are in the range
  if (args->runtime_paddr < epm_start ||
      args->runtime_paddr >= epm_end)
    return 0;
  if (args->user_paddr < epm_start ||
      args->user_paddr >= epm_end)
    return 0;
  if (args->free_paddr < epm_start ||
      args->free_paddr > epm_end)
      // note: free_paddr == epm_end if there's no free memory
    return 0;

  // check the order of physical addresses
  if (args->runtime_paddr > args->user_paddr)
    return 0;
  if (args->user_paddr > args->free_paddr)
    return 0;
  
  return 1;
}

/*********************************
 *
 * Enclave SBI functions
 * These are exposed to S-mode via the sm-sbi interface
 *
 *********************************/


/* This handles creation of a new enclave, based on arguments provided
 * by the untrusted host.
 *
 * This may fail if: it cannot allocate PMP regions, EIDs, etc
 */
unsigned long create_enclave(unsigned long *eidptr, struct keystone_sbi_create_t create_args)
{
  /* EPM and UTM parameters */
  uintptr_t base = create_args.epm_region.paddr;
  size_t size = create_args.epm_region.size;
  uintptr_t utbase = create_args.utm_region.paddr;
  size_t utsize = create_args.utm_region.size;

  enclave_id eid;
  unsigned long ret;
  int region, shared_region;

  /* Runtime parameters */
  if(!is_create_args_valid(&create_args))
    return SBI_ERR_SM_ENCLAVE_ILLEGAL_ARGUMENT;

  /* set params */
  struct runtime_params_t params;
  params.dram_base = base;
  params.dram_size = size;
  params.runtime_base = create_args.runtime_paddr;
  params.user_base = create_args.user_paddr;
  params.free_base = create_args.free_paddr;
  params.untrusted_base = utbase;
  params.untrusted_size = utsize;
  params.free_requested = create_args.free_requested;


  // allocate eid
  ret = SBI_ERR_SM_ENCLAVE_NO_FREE_RESOURCE;
  if (encl_alloc_eid(&eid) != SBI_ERR_SM_ENCLAVE_SUCCESS)
    goto error;

  // create a PMP region bound to the enclave
  ret = SBI_ERR_SM_ENCLAVE_PMP_FAILURE;
  if(pmp_region_init_atomic(base, size, PMP_PRI_ANY, &region, 0))
    goto free_encl_idx;

  // create PMP region for shared memory
  if(pmp_region_init_atomic(utbase, utsize, PMP_PRI_BOTTOM, &shared_region, 0))
    goto free_region;

  // set pmp registers for private region (not shared)
  if(pmp_set_global(region, PMP_NO_PERM))
    goto free_shared_region;

  // cleanup some memory regions for sanity See issue #38
  clean_enclave_memory(utbase, utsize);


  // initialize enclave metadata
  enclaves[eid].eid = eid;

  enclaves[eid].regions[0].pmp_rid = region;
  enclaves[eid].regions[0].type = REGION_EPM;
  enclaves[eid].regions[1].pmp_rid = shared_region;
  enclaves[eid].regions[1].type = REGION_UTM;
#if __riscv_xlen == 32
  enclaves[eid].encl_satp = ((base >> RISCV_PGSHIFT) | (SATP_MODE_SV32 << HGATP_MODE_SHIFT));
#else
  enclaves[eid].encl_satp = ((base >> RISCV_PGSHIFT) | (SATP_MODE_SV39 << HGATP_MODE_SHIFT));
#endif
  enclaves[eid].n_thread = 0;
  enclaves[eid].params = params;

  /* Init enclave state (regs etc) */
  clean_state(&enclaves[eid].threads[0]);

  /* Platform create happens as the last thing before hashing/etc since
     it may modify the enclave struct */
  ret = platform_create_enclave(&enclaves[eid]);
  if (ret)
    goto unset_region;

  /* Validate memory, prepare hash and signature for attestation */
  spin_lock(&encl_lock); // FIXME This should error for second enter.
 
  ret = validate_and_hash_enclave(&enclaves[eid]);
  /* The enclave is fresh if it has been validated and hashed but not run yet. */
  if (ret)
    goto unlock;

  enclaves[eid].state = FRESH;
  /* EIDs are unsigned int in size, copy via simple copy */
  *eidptr = eid;

  spin_unlock(&encl_lock);
  return SBI_ERR_SM_ENCLAVE_SUCCESS;

unlock:
  spin_unlock(&encl_lock);
// free_platform:
  platform_destroy_enclave(&enclaves[eid]);
unset_region:
  pmp_unset_global(region);
free_shared_region:
  pmp_region_free_atomic(shared_region);
free_region:
  pmp_region_free_atomic(region);
free_encl_idx:
  encl_free_eid(eid);
error:
  return ret;
}

/*
 * Fully destroys an enclave
 * Deallocates EID, clears epm, etc
 * Fails only if the enclave isn't running.
 */
unsigned long destroy_enclave(enclave_id eid)
{
  int destroyable;

  spin_lock(&encl_lock);
  destroyable = (ENCLAVE_EXISTS(eid)
                 && enclaves[eid].state <= STOPPED);
  /* update the enclave state first so that
   * no SM can run the enclave any longer */
  if(destroyable)
    enclaves[eid].state = DESTROYING;
  spin_unlock(&encl_lock);

  if(!destroyable)
    return SBI_ERR_SM_ENCLAVE_NOT_DESTROYABLE;


  // 0. Let the platform specifics do cleanup/modifications
  platform_destroy_enclave(&enclaves[eid]);


  // 1. clear all the data in the enclave pages
  // requires no lock (single runner)
  int i;
  void* base;
  size_t size;
  region_id rid;
  for(i = 0; i < ENCLAVE_REGIONS_MAX; i++){
    if(enclaves[eid].regions[i].type == REGION_INVALID ||
       enclaves[eid].regions[i].type == REGION_UTM)
      continue;
    //1.a Clear all pages
    rid = enclaves[eid].regions[i].pmp_rid;
    base = (void*) pmp_region_get_addr(rid);
    size = (size_t) pmp_region_get_size(rid);
    sbi_memset((void*) base, 0, size);

    //1.b free pmp region
    pmp_unset_global(rid);
    pmp_region_free_atomic(rid);
  }

  // 2. free pmp region for UTM
  rid = get_enclave_region_index(eid, REGION_UTM);
  if(rid != -1)
    pmp_region_free_atomic(enclaves[eid].regions[rid].pmp_rid);

  enclaves[eid].encl_satp = 0;
  enclaves[eid].n_thread = 0;
  enclaves[eid].params = (struct runtime_params_t) {0};
  for(i=0; i < ENCLAVE_REGIONS_MAX; i++){
    enclaves[eid].regions[i].type = REGION_INVALID;
  }

  // 3. release eid
  encl_free_eid(eid);

  return SBI_ERR_SM_ENCLAVE_SUCCESS;
}

unsigned long run_enclave(struct sbi_trap_regs *regs, enclave_id eid)
{
  int runable;

  spin_lock(&encl_lock);
  runable = (ENCLAVE_EXISTS(eid)
            && enclaves[eid].state == FRESH);
  if(runable) {
    enclaves[eid].state = RUNNING;
    enclaves[eid].n_thread++;
  }
  spin_unlock(&encl_lock);

  if(!runable) {
    return SBI_ERR_SM_ENCLAVE_NOT_FRESH;
  }

  // Enclave is OK to run, context switch to it
  context_switch_to_enclave(regs, eid, 1);

  return SBI_ERR_SM_ENCLAVE_SUCCESS;
}

unsigned long exit_enclave(struct sbi_trap_regs *regs, enclave_id eid)
{
  int exitable;

  spin_lock(&encl_lock);
  exitable = enclaves[eid].state == RUNNING;
  if (exitable) {
    enclaves[eid].n_thread--;
    if(enclaves[eid].n_thread == 0)
      enclaves[eid].state = STOPPED;
  }
  spin_unlock(&encl_lock);

  if(!exitable)
    return SBI_ERR_SM_ENCLAVE_NOT_RUNNING;

  context_switch_to_host(regs, eid, 0);

  return SBI_ERR_SM_ENCLAVE_SUCCESS;
}

unsigned long stop_enclave(struct sbi_trap_regs *regs, uint64_t request, enclave_id eid)
{
  int stoppable;

  spin_lock(&encl_lock);
  stoppable = enclaves[eid].state == RUNNING;
  if (stoppable) {
    enclaves[eid].n_thread--;
    if(enclaves[eid].n_thread == 0)
      enclaves[eid].state = STOPPED;
  }
  spin_unlock(&encl_lock);

  if(!stoppable)
    return SBI_ERR_SM_ENCLAVE_NOT_RUNNING;

  context_switch_to_host(regs, eid, request == STOP_EDGE_CALL_HOST);

  switch(request) {
    case(STOP_TIMER_INTERRUPT):
      return SBI_ERR_SM_ENCLAVE_INTERRUPTED;
    case(STOP_EDGE_CALL_HOST):
      return SBI_ERR_SM_ENCLAVE_EDGE_CALL_HOST;
    default:
      return SBI_ERR_SM_ENCLAVE_UNKNOWN_ERROR;
  }
}

unsigned long resume_enclave(struct sbi_trap_regs *regs, enclave_id eid)
{
  int resumable;

  spin_lock(&encl_lock);
  resumable = (ENCLAVE_EXISTS(eid)
               && (enclaves[eid].state == RUNNING || enclaves[eid].state == STOPPED)
               && enclaves[eid].n_thread < MAX_ENCL_THREADS);

  if(!resumable) {
    spin_unlock(&encl_lock);
    return SBI_ERR_SM_ENCLAVE_NOT_RESUMABLE;
  } else {
    enclaves[eid].n_thread++;
    enclaves[eid].state = RUNNING;
  }
  spin_unlock(&encl_lock);

  // Enclave is OK to resume, context switch to it
  context_switch_to_enclave(regs, eid, 0);

  return SBI_ERR_SM_ENCLAVE_SUCCESS;
}

/* The shared KEYSTONE_REPORT_SIZE (sdk/include/shared/rop_policy.h) is what
 * the eyrie runtime copies back to attest_enclave() callers and what every
 * caller sizes its report buffer to.  If ATTEST_DATA_MAXLEN (or the report
 * layout) changes without updating that macro, fail the build here rather
 * than silently truncating or overflowing caller buffers. */
_Static_assert(sizeof(struct report) == KEYSTONE_REPORT_SIZE,
               "KEYSTONE_REPORT_SIZE is out of sync with struct report");

unsigned long attest_enclave(uintptr_t report_ptr, uintptr_t data, uintptr_t size, enclave_id eid)
{
  int attestable;
  struct report report;
  int ret;

  if (size > ATTEST_DATA_MAXLEN)
    return SBI_ERR_SM_ENCLAVE_ILLEGAL_ARGUMENT;

  spin_lock(&encl_lock);
  attestable = (ENCLAVE_EXISTS(eid)
                && (enclaves[eid].state >= FRESH));

  if(!attestable) {
    ret = SBI_ERR_SM_ENCLAVE_NOT_INITIALIZED;
    goto err_unlock;
  }

  /* copy data to be signed */
  ret = copy_enclave_data(&enclaves[eid], report.enclave.data,
      data, size);
  report.enclave.data_len = size;

  if (ret) {
    ret = SBI_ERR_SM_ENCLAVE_NOT_ACCESSIBLE;
    goto err_unlock;
  }

#ifdef KEYSTONE_CTR_ENABLED
  /*
   * ROP attestation extension: if the eapp sent a rop_attest_request, read
   * the CTR hardware buffer (still intact at this point — ctr_clear_records
   * is only called on stop_enclave context-switch paths, not here), perform
   * ROP analysis, and overwrite the data section with rop_attest_data before
   * signing.  The SM signature therefore covers the CTR evidence, allowing
   * third parties to verify the vendor policy violation claim.
   */
  if (size >= (uintptr_t)sizeof(struct rop_attest_request)) {
    const struct rop_attest_request *rop_req =
        (const struct rop_attest_request *)report.enclave.data;
    if (rop_req->magic == ROP_ATTEST_MAGIC) {
      struct rop_attest_data rop_out;
      sm_ctr_rop_analyze(&rop_out, rop_req);
      sbi_memcpy(report.enclave.data, &rop_out, sizeof(rop_out));
      report.enclave.data_len = sizeof(rop_out);
      size = sizeof(rop_out); /* signing must cover the full rop_attest_data */
    }
  }

  /* Phase B (#2 Trusted Target Binding): when the eapp submits a monitor
   * report carrying a target satp + .text bounds, measure the executable
   * pages actually mapped there and write the SM's independent
   * measurement into the report BEFORE signing.  Modifies fields in
   * place (no change to `size`), so the signature covers sm_code_*. */
  if (size >= (uintptr_t)sizeof(struct monitor_report)) {
    struct monitor_report *mr =
        (struct monitor_report *)report.enclave.data;
    if (mr->magic == MONITOR_REPORT_MAGIC &&
        mr->sm_target_satp != 0 && mr->sm_text_size != 0) {
      struct code_meas_stats st;
      int mrc = sm_measure_code(mr->sm_target_satp, mr->sm_text_base,
                                mr->sm_text_size, mr->sm_code_hash, &st);
      mr->sm_code_pages   = st.pages_measured;
      mr->sm_code_missing = st.pages_missing;
      mr->sm_code_nonexec = st.pages_nonexec;
      mr->sm_code_wx      = st.pages_wx;
      mr->sm_code_flags   = SM_CODE_MEASURED;
      if (mrc != 0 || st.pages_missing || st.pages_nonexec ||
          st.pages_nonuser)
        mr->sm_code_flags |= SM_CODE_RANGE_INCOMPLETE;
      if (st.pages_wx)
        mr->sm_code_flags |= SM_CODE_WX;
    }
  }
#endif /* KEYSTONE_CTR_ENABLED */

  spin_unlock(&encl_lock); // Don't need to wait while signing, which might take some time

  sbi_memcpy(report.dev_public_key, dev_public_key, PUBLIC_KEY_SIZE);
  sbi_memcpy(report.sm.hash, sm_hash, MDSIZE);
  sbi_memcpy(report.sm.public_key, sm_public_key, PUBLIC_KEY_SIZE);
  sbi_memcpy(report.sm.signature, sm_signature, SIGNATURE_SIZE);
  sbi_memcpy(report.enclave.hash, enclaves[eid].hash, MDSIZE);
  sm_sign(report.enclave.signature,
      &report.enclave,
      sizeof(struct enclave_report)
      - SIGNATURE_SIZE
      - ATTEST_DATA_MAXLEN + size);

  spin_lock(&encl_lock);

  /* copy report to the enclave */
  ret = copy_enclave_report(&enclaves[eid],
      report_ptr,
      &report);

  if (ret) {
    ret = SBI_ERR_SM_ENCLAVE_ILLEGAL_ARGUMENT;
    goto err_unlock;
  }

  ret = SBI_ERR_SM_ENCLAVE_SUCCESS;

err_unlock:
  spin_unlock(&encl_lock);
  return ret;
}

#ifdef KEYSTONE_CTR_ENABLED
/* Phase 3-1: copy snapshots from the SM-private ring into an enclave
 * buffer.  Walks the ring backwards (newest first), skipping uninitialised
 * slots (mtime==0).  Returns SBI success / error in the return value and
 * the number of snapshots actually written via *out_count. */
unsigned long get_ctr_snapshots(uintptr_t dest, uintptr_t dest_size,
                                  unsigned long *out_count, enclave_id eid)
{
  int valid;
  uint32_t head;
  uint32_t count = 0;
  uintptr_t cursor = dest;
  uintptr_t remaining = dest_size;
  unsigned long ret = SBI_ERR_SM_ENCLAVE_SUCCESS;

  if (out_count == NULL)
    return SBI_ERR_SM_ENCLAVE_ILLEGAL_ARGUMENT;
  *out_count = 0;

  spin_lock(&encl_lock);
  valid = (ENCLAVE_EXISTS(eid) && enclaves[eid].state >= FRESH);
  if (!valid) {
    ret = SBI_ERR_SM_ENCLAVE_NOT_INITIALIZED;
    goto unlock;
  }

  head = ctr_snapshot_head();

  /* The trap-entry hook fills the rotating ring at multi-kHz, so any
   * single tamper-drift snapshot in s_ring is overwritten in well under
   * a second -- faster than any sensible host-side orchestration can
   * drive monitor-rop to come fetch it.  The SM therefore copies each
   * alert-bearing snapshot into a separate preserved buffer at detection
   * time; we hand that out first regardless of ring state.  (Phase 1-3+D
   * also preserved ROP_LIKELY heuristic hits here; that path was removed
   * in Phase 4 when ROP detection moved to the verifier.) */
  const struct ctr_snapshot *preserved = ctr_snapshot_get_preserved_alert();
  if (preserved && remaining >= sizeof(struct ctr_snapshot)) {
    if (copy_from_sm(cursor, (void *)preserved, sizeof(*preserved))) {
      ret = SBI_ERR_SM_ENCLAVE_ILLEGAL_ARGUMENT;
      goto unlock;
    }
    cursor    += sizeof(*preserved);
    remaining -= sizeof(*preserved);
    count++;
  }

  for (uint32_t i = 0; i < CTR_SNAPSHOT_RING_LEN; i++) {
    uint32_t idx;
    const struct ctr_snapshot *s;

    if (remaining < sizeof(struct ctr_snapshot))
      break;

    idx = (head + CTR_SNAPSHOT_RING_LEN - 1u - i) % CTR_SNAPSHOT_RING_LEN;
    s = ctr_snapshot_get(idx);

    /* Slot never written since boot -- the rest of the ring is also empty
     * because we always write in increasing head order. */
    if (s->mtime == 0)
      break;

    /* Skip slots that captured an empty CTR (right after ctr_clear_records
     * on enclave context-switch).  These give the consumer no useful
     * branch trace and would otherwise crowd out non-trivial samples. */
    if (s->depth == 0)
      continue;

    if (copy_from_sm(cursor, (void *)s, sizeof(*s))) {
      ret = SBI_ERR_SM_ENCLAVE_ILLEGAL_ARGUMENT;
      goto unlock;
    }

    cursor    += sizeof(*s);
    remaining -= sizeof(*s);
    count++;
  }

  *out_count = count;

unlock:
  spin_unlock(&encl_lock);
  return ret;
}

/* Phase 7+8: copy a snapshot from the SM ring that matches a caller-
 * supplied filter.  The filter has two modes:
 *
 *   target_satp != 0 (Phase 8 path): pin to a specific page table.
 *     The host has resolved the daemon's pid to its Linux satp via
 *     KEYSTONE_IOC_GET_PROC_SATP and passed that value in.  We accept
 *     ONLY snapshots whose s->satp == target_satp.  This is the
 *     reliable path -- different processes have different satps, and
 *     kernel-side address spaces won't match a userspace satp value.
 *
 *   target_satp == 0 (Phase 7 fallback): heuristic filtering.
 *     Walk the ring oldest-first, exclude the calling enclave's own
 *     satp, drop tiny windows, require that more than half of each
 *     candidate's entries land in the requested PC range.  Used when
 *     the host did not supply a daemon satp (e.g. tamper-drift demos
 *     that don't target a specific Linux process).
 *
 * Range filter [range_lo, range_hi) is consulted in both modes as a
 * second-line check: a pinned satp could in theory be reused by a
 * different binary across exec, so we still require the trace to
 * touch the daemon's expected .text. */
unsigned long get_ctr_snapshot_by_range(uintptr_t dest, uintptr_t dest_size,
                                          uintptr_t range_lo, uintptr_t range_hi,
                                          uint64_t  target_satp,
                                          unsigned long *out_found,
                                          enclave_id eid)
{
  int valid;
  uint32_t head;
  unsigned long ret = SBI_ERR_SM_ENCLAVE_SUCCESS;
  uint64_t self_satp;

  if (out_found == NULL)
    return SBI_ERR_SM_ENCLAVE_ILLEGAL_ARGUMENT;
  *out_found = 0;

  if (dest_size < sizeof(struct ctr_snapshot))
    return SBI_ERR_SM_ENCLAVE_ILLEGAL_ARGUMENT;

  if (range_hi <= range_lo)
    return SBI_ERR_SM_ENCLAVE_ILLEGAL_ARGUMENT;

  /* Snapshot satp at SBI entry: this is the calling eapp's page table.
   * Captured here so we don't need a per-enclave satp cache. */
  self_satp = (uint64_t)csr_read(CSR_SATP);

  spin_lock(&encl_lock);
  valid = (ENCLAVE_EXISTS(eid) && enclaves[eid].state >= FRESH);
  if (!valid) {
    ret = SBI_ERR_SM_ENCLAVE_NOT_INITIALIZED;
    goto unlock;
  }

  /* Phase 9: when the caller knows the target_satp, FIRST consult the
   * per-satp preserved table.  That table latches the deepest non-
   * enclave snapshot ever seen for each satp, so attack-rich frames
   * survive ring rotation and we don't have to race the kHz trap
   * stream.  Only fall through to the ring walk if the table has
   * nothing for this satp. */
  if (target_satp != 0) {
    const struct ctr_snapshot *p =
        ctr_snapshot_get_preserved_for_satp(target_satp);
    if (p) {
      /* Cross-check the range constraint as a second-line filter. */
      int hits = 0;
      for (uint32_t k = 0; k < p->depth; k++) {
        uint64_t from = p->entries[k].from;
        if (from >= (uint64_t)range_lo && from < (uint64_t)range_hi) {
          hits = 1; break;
        }
      }
      if (hits) {
        if (copy_from_sm(dest, (void *)p, sizeof(*p))) {
          ret = SBI_ERR_SM_ENCLAVE_ILLEGAL_ARGUMENT;
          goto unlock;
        }
        *out_found = 1;
        goto unlock;
      }
    }
  }

  head = ctr_snapshot_head();

  /* In Phase 8 mode (target_satp != 0) we walk newest-first because the
   * MOST RECENT snapshot tagged with the daemon's satp is the one that
   * captures any post-attack activity (the daemon's pause() in win()
   * does still produce traps because of timer interrupts, and traps
   * fired while the daemon was running stamp the snapshot with its
   * satp).  In the legacy heuristic mode we walk oldest-first since
   * the daemon ran before the monitor enclave and the heuristic relies
   * on age to distinguish daemon vs enclave bootstrap.  */
  for (uint32_t i = 0; i < CTR_SNAPSHOT_RING_LEN; i++) {
    uint32_t idx;
    if (target_satp != 0)
      idx = (head + CTR_SNAPSHOT_RING_LEN - 1u - i) % CTR_SNAPSHOT_RING_LEN;
    else
      idx = (head + i) % CTR_SNAPSHOT_RING_LEN;
    const struct ctr_snapshot *s = ctr_snapshot_get(idx);

    if (s->mtime == 0)
      continue;       /* unused slot */
    if (s->depth == 0)
      continue;

    if (target_satp != 0) {
      /* Phase 8/10: hard match on satp PPN.  We compare on the low
       * 44 bits because the driver constructs an Sv39 satp (mode=8,
       * asid=0) from mm->pgd while Linux loads the actual register
       * in Sv48 mode with an allocated ASID -- modes and ASID bits
       * differ but PPN uniquely identifies the page table.  No depth
       * threshold here: even a tiny window from the daemon is more
       * useful than whatever else happens to be in the ring. */
      const uint64_t SATP_PPN_MASK = 0xfffffffffffULL;
      if ((s->satp & SATP_PPN_MASK) != ((uint64_t)target_satp & SATP_PPN_MASK))
        continue;
    } else {
      /* Phase 7 heuristic mode: exclude the calling eapp's own startup
       * branches; require a substantial window to avoid loader/runtime
       * micro-traces. */
      if (s->depth < 16u)
        continue;
      if (s->satp == self_satp)
        continue;
    }

    /* Range cross-check (always on): even with a pinned satp the trace
     * must touch the daemon's expected .text bounds. */
    uint32_t hits = 0;
    for (uint32_t k = 0; k < s->depth; k++) {
      uint64_t from = s->entries[k].from;
      if (from >= (uint64_t)range_lo && from < (uint64_t)range_hi)
        hits++;
    }
    if (target_satp != 0) {
      if (hits == 0)
        continue;       /* no daemon-text branches at all */
    } else {
      if (hits * 2u <= s->depth)
        continue;       /* not predominantly the daemon */
    }

    if (copy_from_sm(dest, (void *)s, sizeof(*s))) {
      ret = SBI_ERR_SM_ENCLAVE_ILLEGAL_ARGUMENT;
      goto unlock;
    }
    *out_found = 1;
    break;
  }

unlock:
  spin_unlock(&encl_lock);
  return ret;
}

unsigned long get_ctr_watch_frame(uintptr_t dest, uintptr_t dest_size,
                                    uint64_t  target_satp, uint32_t slot,
                                    unsigned long *out_count,
                                    enclave_id eid)
{
  int valid;
  unsigned long ret = SBI_ERR_SM_ENCLAVE_SUCCESS;

  if (out_count == NULL)
    return SBI_ERR_SM_ENCLAVE_ILLEGAL_ARGUMENT;
  *out_count = 0;

  if (dest_size < sizeof(struct ctr_snapshot))
    return SBI_ERR_SM_ENCLAVE_ILLEGAL_ARGUMENT;

  spin_lock(&encl_lock);
  valid = (ENCLAVE_EXISTS(eid) && enclaves[eid].state >= FRESH);
  if (!valid) {
    ret = SBI_ERR_SM_ENCLAVE_NOT_INITIALIZED;
    goto unlock;
  }

  *out_count = ctr_snapshot_get_preserved_count(target_satp);
  if (slot >= *out_count) {
    ret = SBI_ERR_SM_ENCLAVE_NOT_ACCESSIBLE;   /* slot >= count */
    goto unlock;
  }

  const struct ctr_snapshot *s =
      ctr_snapshot_get_preserved_slot(target_satp, slot);
  if (!s) {
    ret = SBI_ERR_SM_ENCLAVE_NOT_ACCESSIBLE;
    goto unlock;
  }

  if (copy_from_sm(dest, (void *)s, sizeof(*s))) {
    ret = SBI_ERR_SM_ENCLAVE_ILLEGAL_ARGUMENT;
    goto unlock;
  }

unlock:
  spin_unlock(&encl_lock);
  return ret;
}
#endif /* KEYSTONE_CTR_ENABLED */

unsigned long get_sealing_key(uintptr_t sealing_key, uintptr_t key_ident,
                                 size_t key_ident_size, enclave_id eid)
{
  struct sealing_key *key_struct = (struct sealing_key *)sealing_key;
  int ret;

  /* derive key */
  ret = sm_derive_sealing_key((unsigned char *)key_struct->key,
                              (const unsigned char *)key_ident, key_ident_size,
                              (const unsigned char *)enclaves[eid].hash);
  if (ret)
    return SBI_ERR_SM_ENCLAVE_UNKNOWN_ERROR;

  /* sign derived key */
  sm_sign((void *)key_struct->signature, (void *)key_struct->key,
          SEALING_KEY_SIZE);

  return SBI_ERR_SM_ENCLAVE_SUCCESS;
}
