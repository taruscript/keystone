/* SPDX-License-Identifier: BSD-2-Clause */
#include "monitor_host.h"

#include <cassert>
#include <cstdio>
#include <cstring>

#include "edge/edge_call.h"
#include "verifier/report.h"

/* ── SharedBuf helpers ──────────────────────────────────────────────── */

std::optional<std::pair<uintptr_t, size_t>> SharedBuf::args() const {
  uintptr_t off = ec_->call_arg_offset;
  if (off > len_ - buf_ || off > len_)
    return std::nullopt;
  return std::pair<uintptr_t, size_t>{buf_ + off, ec_->call_arg_size};
}

bool SharedBuf::setup_wrapped_ret(const void* data, size_t size) {
  /* Layout in shared buffer (after edge_call header):
   *   [ edge_data wrapper | raw bytes ]                          */
  uintptr_t payload_start = data_section() + sizeof(struct edge_data);
  if (payload_start + size > buf_ + len_)
    return false;

  std::memcpy(reinterpret_cast<void*>(payload_start), data, size);

  struct edge_data wrapper;
  wrapper.size   = size;
  wrapper.offset = payload_start - buf_;
  std::memcpy(reinterpret_cast<void*>(data_section()), &wrapper,
              sizeof(wrapper));

  ec_->return_data.call_ret_size   = sizeof(struct edge_data);
  ec_->return_data.call_ret_offset = data_section() - buf_;
  return true;
}

/* ── MonitorHost ────────────────────────────────────────────────────────── */

void MonitorHost::handle_get_nonce(SharedBuf& sb) {
  /* runner.cpp stores the challenge in its CLI representation (64 hex
   * characters), while the signed report and verifier use the decoded
   * 32-byte value.  Passing the ASCII string made --expect-nonce compare
   * binary bytes against ASCII and reject every otherwise-fresh report. */
  unsigned char decoded[32];
  if (nonce_.size() != 64) {
    sb.set_bad_ptr();
    return;
  }
  for (size_t i = 0; i < sizeof(decoded); i++) {
    auto nibble = [](char c) -> int {
      if (c >= '0' && c <= '9') return c - '0';
      if (c >= 'a' && c <= 'f') return c - 'a' + 10;
      if (c >= 'A' && c <= 'F') return c - 'A' + 10;
      return -1;
    };
    int hi = nibble(nonce_[2 * i]);
    int lo = nibble(nonce_[2 * i + 1]);
    if (hi < 0 || lo < 0) {
      sb.set_bad_ptr();
      return;
    }
    decoded[i] = static_cast<unsigned char>((hi << 4) | lo);
  }

  if (sb.setup_wrapped_ret(decoded, sizeof(decoded)))
    sb.set_ok();
  else
    sb.set_bad_ptr();
}

void MonitorHost::handle_copy_report(SharedBuf& sb) {
  auto av = sb.args();
  if (!av) { sb.set_bad_off(); return; }

  auto [ptr, sz] = *av;
  report_ = std::make_unique<Report>();
  report_->fromBytes(reinterpret_cast<byte*>(ptr));
  sb.set_ok();
}

void MonitorHost::handle_get_binary_info(SharedBuf& sb) {
  /* Always return a struct -- if the host runner did not configure
   * binary info we send a zeroed one so the eapp can detect the
   * "no info supplied" case via text_size == 0. */
  struct binary_info bi = have_binary_info_ ? binary_info_ : binary_info{};
  if (sb.setup_wrapped_ret(&bi, sizeof(bi)))
    sb.set_ok();
  else
    sb.set_bad_ptr();
}

void MonitorHost::dispatch(void* shbuf) {
  auto* ec = reinterpret_cast<struct edge_call*>(shbuf);
  uintptr_t base = reinterpret_cast<uintptr_t>(shbuf);
  /* Buffer length matches the 32 KiB UTM region configured in
   * runner.cpp via setUntrustedSize().  Sized to hold a signed
   * `struct report` (~8.4 KiB with ATTEST_DATA_MAXLEN=8192, i.e.
   * K=8 frames in monitor_report) plus the edge_call header and
   * margin for the other ocall payloads. */
  SharedBuf sb(base, 32 * 1024, ec);

  switch (ec->call_id) {
    case OCALL_GET_NONCE:        handle_get_nonce(sb);        break;
    case OCALL_COPY_REPORT:      handle_copy_report(sb);      break;
    case OCALL_GET_BINARY_INFO:  handle_get_binary_info(sb);  break;
    default:
      printf("[host] unknown ocall id %lu\n", ec->call_id);
      sb.set_bad_ptr();
  }
}

Report MonitorHost::run() {
  Keystone::Enclave enclave;
  enclave.init(eapp_.c_str(), rt_.c_str(), ld_.c_str(), params_);

  enclave.registerOcallDispatch([this](void* buf) { dispatch(buf); });

  uintptr_t retval;
  enclave.run(&retval);

  if (!report_)
    throw std::runtime_error("enclave did not return a report");

  return *report_;
}
