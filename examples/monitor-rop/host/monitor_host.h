/* SPDX-License-Identifier: BSD-2-Clause */
#pragma once

#include <memory>
#include <optional>
#include <string>

#include "edge/edge_common.h"
#include "host/keystone.h"
#include "verifier/Report.hpp"
#include "shared/rop_policy.h"

#define OCALL_COPY_REPORT      1
#define OCALL_GET_NONCE        2
#define OCALL_GET_BINARY_INFO  3   /* Phase 7: SHA3-256 + .text bounds */

/* Wraps the shared-buffer pointer arithmetic used by all ocall handlers. */
class SharedBuf {
public:
  SharedBuf(uintptr_t buf, size_t len, struct edge_call* ec)
    : buf_(buf), len_(len), ec_(ec) {}

  /* Resolve the incoming argument pointer. */
  std::optional<std::pair<uintptr_t, size_t>> args() const;

  void set_ok()       { ec_->return_data.call_status = CALL_STATUS_OK; }
  void set_bad_ptr()  { ec_->return_data.call_status = CALL_STATUS_BAD_PTR; }
  void set_bad_off()  { ec_->return_data.call_status = CALL_STATUS_BAD_OFFSET; }

  /* Copy data into the shared buffer and set up the return descriptor. */
  bool setup_wrapped_ret(const void* data, size_t size);

private:
  uintptr_t          buf_;
  size_t             len_;
  struct edge_call*  ec_;

  uintptr_t data_section() const {
    return buf_ + sizeof(struct edge_call);
  }
};

/* Runs the enclave and returns the attestation report. */
class MonitorHost {
public:
  MonitorHost(const std::string& eapp, const std::string& rt,
           const std::string& ld,  Keystone::Params params,
           std::string nonce)
    : eapp_(eapp), rt_(rt), ld_(ld), params_(params),
      nonce_(std::move(nonce)) {}

  /* Optional binary-info bundle handed to the eapp via OCALL.
   * When set, the eapp uses these to filter the SM ring and embed
   * the daemon SHA3-256 into report.expected_binary_hash. */
  void set_binary_info(const struct binary_info& bi) {
    binary_info_     = bi;
    have_binary_info_ = true;
  }

  /* Runs the enclave; returns the filled attestation report. */
  Report run();

private:
  std::string         eapp_, rt_, ld_;
  Keystone::Params    params_;
  std::string         nonce_;
  std::unique_ptr<Report> report_;

  bool                have_binary_info_ = false;
  struct binary_info  binary_info_{};

  void dispatch(void* shbuf);
  void handle_get_nonce(SharedBuf& sb);
  void handle_copy_report(SharedBuf& sb);
  void handle_get_binary_info(SharedBuf& sb);
};
