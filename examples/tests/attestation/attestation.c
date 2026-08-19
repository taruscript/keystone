//******************************************************************************
// Copyright (c) 2018, The Regents of the University of California (Regents).
// All Rights Reserved. See LICENSE for license details.
//------------------------------------------------------------------------------
#include "app/eapp_utils.h"
#include "app/string.h"
#include "app/syscall.h"
#include "shared/rop_policy.h"   /* KEYSTONE_REPORT_SIZE */

#include "edge_wrapper.h"

void EAPP_ENTRY eapp_entry(){
  edge_init();

  char* data = "nonce";
  /* Must hold a full signed report (KEYSTONE_REPORT_SIZE); static so the
   * ~8.5 KiB report does not blow the enclave stack. */
  static char buffer[KEYSTONE_REPORT_SIZE];

  attest_enclave((void*) buffer, data, 5);

  ocall_copy_report(buffer, 2048);

  EAPP_RETURN(0);
}
