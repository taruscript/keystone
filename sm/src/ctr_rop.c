/* SPDX-License-Identifier: BSD-2-Clause */
#include "ctr_rop.h"

#ifdef KEYSTONE_CTR_ENABLED

#include <sbi/riscv_asm.h>
#include <sbi/sbi_string.h>

/*
 * ROP detection thresholds.
 *
 * ROP_RETURN_EXCESS = 0: any net excess of RETURNs over CALLs is flagged.
 * Rationale: on the exploit path, note_main is entered via a normal CALL
 * but "returned" via a corrupted ra that triggers a gadget chain.  The chain
 * produces k extra RETURN entries with no matching CALLs, yielding an excess
 * of (k - 1) where k = number of gadget hops.  With k=2, excess = 1 > 0.
 * On the normal (no-exploit) path, attest_and_report is entered via a CALL
 * from main, so the count stays balanced (excess < 0).
 *
 * ROP_GADGET_THRESH: consecutive short-distance returns (same gadget
 * address → from - prev_from = 0, so this path is inactive for ret-chains).
 */
#define ROP_RETURN_EXCESS   0
#define ROP_GADGET_THRESH   3
#define ROP_SHORT_DISTANCE  32   /* bytes between consecutive sources */

/*
 * Read one CTR entry via SISELECT indirect access.
 * Returns 1 if the entry is valid (CTRSOURCE_VALID set), 0 otherwise.
 * M-mode can access S-mode CSRs directly; no privilege switch needed.
 */
static int ctr_read_entry(uint32_t idx,
                           uint64_t *from, uint64_t *to,
                           uint32_t *type,  uint32_t *misp)
{
  uintptr_t src, tgt, data;
  uintptr_t saved = csr_read(CSR_SISELECT);

  csr_write(CSR_SISELECT, CTR_ENTRIES_FIRST + idx);
  src  = csr_read(CSR_SIREG);    /* CTRSOURCE: from address + VALID bit */
  tgt  = csr_read(CSR_SIREG2);   /* CTRTARGET: to address + MISP bit   */
  data = csr_read(CSR_SIREG3);   /* CTRDATA:   type + cycle info        */
  csr_write(CSR_SISELECT, saved);

  if (!(src & CTRSOURCE_VALID))
    return 0;

  *from = (uint64_t)(src  & ~CTRSOURCE_VALID);
  *to   = (uint64_t)(tgt  & ~CTRTARGET_MISP);
  *type = (uint32_t)(data &  CTRDATA_TYPE_MASK);
  *misp = (tgt & CTRTARGET_MISP) ? 1u : 0u;
  return 1;
}

void sm_ctr_rop_analyze(struct rop_attest_data *out,
                         const struct rop_attest_request *req)
{
  uintptr_t depth_reg = csr_read(CSR_SCTRDEPTH) & SCTRDEPTH_MASK;
  /* depth field encoding: 0→16, 1→32, 2→64, 3→128, 4→256 entries */
  uint32_t max_entries = 16u << (uint32_t)depth_reg;
  if (max_entries > 256u) max_entries = 256u;

  uint32_t ret_count    = 0;
  uint32_t call_count   = 0;
  uint32_t gadget_count = 0;
  uint32_t captured     = 0;
  uint64_t prev_from    = 0;
  int      have_prev    = 0;

  sbi_memset(out, 0, sizeof(*out));
  out->magic   = ROP_ATTEST_MAGIC;
  out->version = ROP_REPORT_VERSION;
  sbi_memcpy(out->nonce, req->nonce, 32);

  for (uint32_t i = 0; i < max_entries; i++) {
    uint64_t from, to;
    uint32_t type, misp;

    if (!ctr_read_entry(i, &from, &to, &type, &misp))
      continue;

    /* Capture evidence (up to MAX_ROP_ENTRIES entries) */
    if (captured < MAX_ROP_ENTRIES) {
      out->entries[captured].from  = from;
      out->entries[captured].to    = to;
      out->entries[captured].type  = type;
      out->entries[captured].flags = misp;
      captured++;
    }

    switch (type) {
      case CTR_TYPE_RETURN:
        ret_count++;
        /*
         * Short gadget: a RETURN whose source address is very close
         * to the previous control-flow transfer source.  In legitimate
         * code each return comes after a longer function body.
         */
        if (have_prev && from > prev_from &&
            (from - prev_from) < (uint64_t)ROP_SHORT_DISTANCE)
          gadget_count++;
        break;

      case CTR_TYPE_DIRECT_CALL:
      case CTR_TYPE_INDIRECT_CALL:
        call_count++;
        break;

      default:
        break;
    }

    prev_from = from;
    have_prev = 1;
  }

  out->ret_count    = ret_count;
  out->call_count   = call_count;
  out->gadget_count = gadget_count;
  out->entry_count  = captured;

  if (captured == 0)
    out->flags |= ROP_CTR_EMPTY_FLAG;

  /*
   * Vendor policy: ROP is "unintended use" when:
   *   (a) returns greatly outnumber calls (unbalanced call/ret stack), OR
   *   (b) multiple short-distance returns indicate gadget chaining.
   */
  if ((ret_count > call_count + (uint32_t)ROP_RETURN_EXCESS) ||
      (gadget_count > (uint32_t)ROP_GADGET_THRESH))
    out->flags |= ROP_DETECTED_FLAG;
}

#endif /* KEYSTONE_CTR_ENABLED */
