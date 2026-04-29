/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * telnet-rop host runner — CTF edition.
 *
 * Usage:
 *   telnet-runner <eapp> <eyrie-rt> <loader.bin> [--port N]
 *
 * For each TCP connection:
 *   1. Forwards eapp output (OCALL_WRITE) to the client.
 *   2. Reads ALL client input, returns it to eapp on OCALL_GET_INPUT.
 *   3. Receives the attestation report (OCALL_SEND_REPORT) and prints it.
 *
 * Client protocol:
 *   Connect → receive banner → send mode byte + optional payload → close
 *   write end (shutdown SHUT_WR) → receive attestation verdict.
 */
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <optional>
#include <string>
#include <vector>
#include <stdexcept>

#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include "edge/edge_call.h"
#include "edge/edge_common.h"
#include "host/keystone.h"
#include "verifier/Report.hpp"
#include "shared/rop_policy.h"

#define OCALL_WRITE        1
#define OCALL_GET_INPUT    2
#define OCALL_SEND_REPORT  3
#define OCALL_SPAWN_SHELL  5

/* ── SharedBuf ───────────────────────────────────────────────────── */

class SharedBuf {
public:
  SharedBuf(uintptr_t base, size_t len, struct edge_call* ec)
    : base_(base), len_(len), ec_(ec) {}

  std::optional<std::pair<uintptr_t,size_t>> args() const {
    uintptr_t off = ec_->call_arg_offset;
    if (off > len_) return std::nullopt;
    return std::pair<uintptr_t,size_t>{base_ + off, ec_->call_arg_size};
  }

  bool put_ret(const void* data, size_t size) {
    uintptr_t payload = data_sec() + sizeof(struct edge_data);
    if (payload + size > base_ + len_) return false;
    std::memcpy(reinterpret_cast<void*>(payload), data, size);
    struct edge_data wd; wd.size = size; wd.offset = payload - base_;
    std::memcpy(reinterpret_cast<void*>(data_sec()), &wd, sizeof(wd));
    ec_->return_data.call_ret_size   = sizeof(struct edge_data);
    ec_->return_data.call_ret_offset = data_sec() - base_;
    return true;
  }

  void ok()      { ec_->return_data.call_status = CALL_STATUS_OK; }
  void bad_ptr() { ec_->return_data.call_status = CALL_STATUS_BAD_PTR; }
  void bad_off() { ec_->return_data.call_status = CALL_STATUS_BAD_OFFSET; }

private:
  uintptr_t data_sec() const { return base_ + sizeof(struct edge_call); }
  uintptr_t base_; size_t len_; struct edge_call* ec_;
};

/* ── ScrofaHost ──────────────────────────────────────────────────── */

class ScrofaHost {
public:
  ScrofaHost(const std::string& eapp, const std::string& rt,
             const std::string& ld, Keystone::Params params, int fd)
    : eapp_(eapp), rt_(rt), ld_(ld), params_(params), fd_(fd) {}

  void run() {
    Keystone::Enclave enc;
    if (enc.init(eapp_.c_str(), rt_.c_str(), ld_.c_str(), params_)
        != Keystone::Error::Success)
      throw std::runtime_error("enc.init failed");
    enc.registerOcallDispatch([this](void* b){ dispatch(b); });
    uintptr_t retval = 0;
    if (enc.run(&retval) != Keystone::Error::Success)
      throw std::runtime_error("enc.run failed");
  }

private:
  std::string      eapp_, rt_, ld_;
  Keystone::Params params_;
  int              fd_;
  std::vector<uint8_t> input_buf_;  /* accumulated client input */

  void dispatch(void* shbuf) {
    auto* ec   = reinterpret_cast<struct edge_call*>(shbuf);
    uintptr_t b = reinterpret_cast<uintptr_t>(shbuf);
    SharedBuf sb(b, 8192, ec);
    switch (ec->call_id) {
      case OCALL_WRITE:       handle_write(sb);       break;
      case OCALL_GET_INPUT:   handle_get_input(sb);   break;
      case OCALL_SEND_REPORT: handle_send_report(sb); break;
      case OCALL_SPAWN_SHELL: handle_spawn_shell(sb); break;
      default:
        fprintf(stderr, "[host] unknown ocall %lu\n", ec->call_id);
        sb.bad_ptr();
    }
  }

  /* eapp → client: forward text */
  void handle_write(SharedBuf& sb) {
    auto av = sb.args();
    if (!av) { sb.bad_off(); return; }
    auto [ptr, sz] = *av;
    const char* s = reinterpret_cast<const char*>(ptr);
    ssize_t written = write(fd_, s, sz);
    (void)written;
    sb.ok();
  }

  /*
   * eapp requests all client input.
   * Read from TCP until the client closes the write side (shutdown SHUT_WR)
   * or sends the sentinel "\n--\n".
   */
  void handle_get_input(SharedBuf& sb) {
    input_buf_.clear();
    char tmp[256];
    while (true) {
      ssize_t n = read(fd_, tmp, sizeof(tmp));
      if (n <= 0) break;
      for (ssize_t i = 0; i < n; i++) input_buf_.push_back((uint8_t)tmp[i]);
      /* sentinel: line consisting solely of "--" */
      if (input_buf_.size() >= 4) {
        auto& v = input_buf_;
        size_t sz = v.size();
        if (v[sz-4]=='\n' && v[sz-3]=='-' && v[sz-2]=='-' && v[sz-1]=='\n') {
          input_buf_.resize(sz - 4);
          break;
        }
      }
      if (input_buf_.size() >= 4096) break;
    }
    if (!sb.put_ret(input_buf_.data(), input_buf_.size())) { sb.bad_ptr(); return; }
    sb.ok();
  }

  /*
   * Hidden shell surface for the CTF.
   * The enclave never calls this on the normal path; only a hijacked return
   * chain should land in rop_spawn_shell() and trigger this OCALL.
   */
  void handle_spawn_shell(SharedBuf& sb) {
    const char* msg =
      "\n[host] ROP-only shell surface reached. Handing socket to /bin/sh...\n";
    write(fd_, msg, strlen(msg));

    pid_t pid = fork();
    if (pid < 0) {
      const char* err = "\n[host] fork failed while spawning shell\n";
      write(fd_, err, strlen(err));
      sb.ok();
      return;
    }

    if (pid == 0) {
      dup2(fd_, STDIN_FILENO);
      dup2(fd_, STDOUT_FILENO);
      dup2(fd_, STDERR_FILENO);
      if (fd_ > STDERR_FILENO) close(fd_);

      char* const argv[] = {
        const_cast<char*>("/bin/sh"),
        const_cast<char*>("-i"),
        nullptr,
      };
      execv("/bin/sh", argv);
      dprintf(STDERR_FILENO, "[host] execv(/bin/sh) failed: %s\n", strerror(errno));
      _exit(127);
    }

    sb.ok();
  }

  void handle_send_report(SharedBuf& sb) {
    auto av = sb.args();
    if (!av) { sb.bad_off(); return; }
    auto [ptr, sz] = *av;

    Report report;
    report.fromBytes(reinterpret_cast<byte*>(ptr));

    const void* data  = report.getDataSection();
    size_t      dsize = report.getDataSize();

    char msg[4096]; int mlen;

    if (dsize < sizeof(struct rop_attest_data)) {
      mlen = snprintf(msg, sizeof(msg),
                      "\n[SM] data section too small — CTR not enabled?\n");
      write(fd_, msg, mlen);
      sb.ok(); return;
    }

    const auto* rd = static_cast<const struct rop_attest_data*>(data);
    if (rd->magic != ROP_ATTEST_MAGIC) {
      mlen = snprintf(msg, sizeof(msg), "\n[SM] magic mismatch\n");
      write(fd_, msg, mlen);
      sb.ok(); return;
    }

    /* summary */
    mlen = snprintf(msg, sizeof(msg),
      "\n=== Keystone CTR Attestation Report ===\n"
      "ret / call : %u / %u\n"
      "gadgets    : %u\n"
      "CTR entries: %u\n",
      rd->ret_count, rd->call_count, rd->gadget_count, rd->entry_count);
    write(fd_, msg, mlen);

    /* branch trace */
    if (rd->entry_count > 0) {
      const char* hdr =
        "\n  idx  type            from               to\n"
        "  ---  --------------  -----------------  -----------------\n";
      write(fd_, hdr, strlen(hdr));
      uint32_t show = rd->entry_count < (uint32_t)MAX_ROP_ENTRIES
                      ? rd->entry_count : (uint32_t)MAX_ROP_ENTRIES;
      for (uint32_t i = 0; i < show; i++) {
        const auto& e = rd->entries[i];
        int n = snprintf(msg, sizeof(msg),
          "  %3u  %-14s  0x%016lx  0x%016lx\n",
          i, rop_branch_type_str(e.type),
          (unsigned long)e.from, (unsigned long)e.to);
        write(fd_, msg, n);
      }
    }

    /* verdict */
    const char* verdict;
    if (rd->flags & ROP_CTR_EMPTY_FLAG)
      verdict = "\nVERDICT: INCONCLUSIVE (CTR empty)\n";
    else if (rd->flags & ROP_DETECTED_FLAG)
      verdict =
        "\n*** VENDOR POLICY VIOLATION ***\n"
        "SM detected ROP attack. Evidence signed by device key.\n";
    else
      verdict = "\nVERDICT: Normal operation — no ROP detected.\n";
    write(fd_, verdict, strlen(verdict));

    sb.ok();
  }
};

/* ── TCP server ──────────────────────────────────────────────────── */

static int make_server(int port) {
  int fd = socket(AF_INET, SOCK_STREAM, 0);
  if (fd < 0) { perror("socket"); exit(1); }
  int opt = 1;
  setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
  int flags = fcntl(fd, F_GETFD);
  if (flags >= 0) fcntl(fd, F_SETFD, flags | FD_CLOEXEC);
  struct sockaddr_in addr = {};
  addr.sin_family = AF_INET; addr.sin_addr.s_addr = INADDR_ANY;
  addr.sin_port = htons((uint16_t)port);
  if (bind(fd, (struct sockaddr*)&addr, sizeof(addr)) < 0) { perror("bind"); exit(1); }
  if (listen(fd, 4) < 0) { perror("listen"); exit(1); }
  return fd;
}

int main(int argc, char* argv[]) {
  if (argc < 4) {
    fprintf(stderr, "Usage: %s <eapp> <eyrie-rt> <loader.bin> [--port N]\n", argv[0]);
    return 1;
  }
  const char* eapp = argv[1], *rt = argv[2], *ld = argv[3];
  int port = 7777;
  for (int i = 4; i < argc; i++)
    if (strcmp(argv[i], "--port") == 0 && i+1 < argc) port = atoi(argv[++i]);

  int srv = make_server(port);
  printf("[host] Listening on :%d\n", port);
  fflush(stdout);

  Keystone::Params params;

  while (true) {
    struct sockaddr_in peer = {}; socklen_t plen = sizeof(peer);
    int cfd = accept(srv, (struct sockaddr*)&peer, &plen);
    if (cfd < 0) { perror("accept"); continue; }
    char ip[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &peer.sin_addr, ip, sizeof(ip));
    printf("[host] connection from %s\n", ip); fflush(stdout);
    try {
      ScrofaHost h(eapp, rt, ld, params, cfd);
      h.run();
    } catch (const std::exception& e) {
      fprintf(stderr, "[host] error: %s\n", e.what());
    }
    close(cfd);
    printf("[host] closed\n"); fflush(stdout);
  }
  close(srv);
}
