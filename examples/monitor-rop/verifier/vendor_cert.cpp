/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * vendor-cert -- vendor-signed control-flow certificate tool.
 *
 * Realises the three protocols of the resale trust pipeline
 * (thesis chapter 4) as host/guest CLI subcommands, layered on top of
 * the device-side hardware attestation already produced by
 * monitor-runner (report.json = the evidence E with the Keystone
 * Device->SM->Enclave signature sigma_D):
 *
 *   keygen    <vendor_sk.hex> <vendor_vk.hex>
 *       Generate a vendor Ed25519 keypair (sigma_V root).
 *
 *   create    <report.json> <cfg.json> <binary> <vendor_sk.hex>
 *             [-o cert.json] [--dev-pubkey <hex>]
 *       CreateVendorSignedCertificate().  Evaluate the judgement
 *       predicate Valid(E) -- (a) sigma_D chain, (b) binary hash vs
 *       the CFG reference, (c) trace ⊆ CFG, (d) no CTR-config drift --
 *       and emit a vendor-signed certificate binding device identity,
 *       firmware identity, CFG reference, evidence digest, verdict and
 *       freshness.
 *
 *   verify    <cert.json> <vendor_vk.hex>
 *       VerifyCertificate().  Check sigma_V, the verdict b and the
 *       freshness window.  Device-independent: a marketplace can run
 *       this without the physical device.
 *
 *   remeasure <cert.json> <report'.json> <cfg.json> <binary>
 *             <vendor_vk.hex> [--dev-pubkey <hex>]
 *       CFlogReMeasurement().  Verify the certificate, then re-evaluate
 *       the predicate on a FRESH evidence E' and confirm same-device
 *       identity, firmware invariance and runtime integrity against the
 *       same vendor reference.  Replaces raw-CFlog equality (L == L')
 *       with predicate re-evaluation, which is well defined for the
 *       non-deterministic CTR trace.
 */
#include <cctype>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

/* sha3.h has no extern "C" guards.  It must be included with C linkage
 * BEFORE Report.hpp (which pulls it in as C++), so the include guard
 * then blocks the C++ re-declaration and the C symbols compiled into
 * KEYSTONE_LIB_VERIFIER resolve.  Mirrors cfg_check.cpp. */
extern "C" {
#include "common/sha3.h"
}

#include "verifier/Report.hpp"
#include "verifier/test_dev_key.h"
#include "verifier/json11.h"
#include "verifier/ed25519/ed25519.h"
#include "shared/rop_policy.h"

#include "cfg_check.hpp"

/* Ed25519 sizes from the Keystone verifier library. */
static const size_t VK_SIZE   = 32;   /* public key  */
static const size_t SK_SIZE   = 64;   /* private key (expanded) */
static const size_t SIG_SIZE  = 64;   /* signature   */
static const size_t SEED_SIZE = 32;
static const size_t HASH_SIZE = 32;   /* SHA3-256    */
/* #5a: id_D binds the cert to the DEVICE, so it is SHA3-256 of the device
 * attestation public key pk_D (32B), NOT the SM measurement -- the latter
 * is identical across every device running the same SM build and cannot
 * bind a certificate to one device. */
static const size_t IDD_SIZE  = HASH_SIZE; /* id_D = SHA3-256(pk_D) = 32 */
static const size_t MEAS_SIZE = MDSIZE;    /* SM/enclave measurement (SHA3-512)=64 */
static const size_t SERIAL_SIZE = 16;

static const int    CERT_VERSION = 2;   /* v2: id_D=SHA3-256(pk_D), ctx_id */

/* ── small helpers ─────────────────────────────────────────────────── */

static std::string bytes_to_hex(const uint8_t* b, size_t n) {
  static const char* h = "0123456789abcdef";
  std::string s;
  s.reserve(n * 2);
  for (size_t i = 0; i < n; i++) { s += h[b[i] >> 4]; s += h[b[i] & 0xf]; }
  return s;
}

static std::vector<uint8_t> hex_to_bytes(const std::string& hex) {
  std::vector<uint8_t> out;
  for (size_t i = 0; i + 1 < hex.size(); i += 2) {
    unsigned v = 0;
    std::istringstream ss(hex.substr(i, 2));
    ss >> std::hex >> v;
    out.push_back(static_cast<uint8_t>(v));
  }
  return out;
}

static bool read_file_string(const char* path, std::string& out) {
  std::ifstream f(path);
  if (!f) return false;
  out.assign((std::istreambuf_iterator<char>(f)),
              std::istreambuf_iterator<char>());
  return true;
}

static bool read_file_bytes(const char* path, std::vector<uint8_t>& out) {
  std::ifstream f(path, std::ios::binary);
  if (!f) return false;
  out.assign((std::istreambuf_iterator<char>(f)),
              std::istreambuf_iterator<char>());
  return true;
}

static void sha3_256(const void* data, size_t len, uint8_t out[HASH_SIZE]) {
  sha3(data, len, out, (int)HASH_SIZE);
}

/* ed25519_create_seed() is not compiled into the verifier library
 * (seed.c is absent), so draw randomness from /dev/urandom directly. */
static bool fill_random(uint8_t* buf, size_t n) {
  std::ifstream u("/dev/urandom", std::ios::binary);
  if (!u) return false;
  u.read(reinterpret_cast<char*>(buf), (std::streamsize)n);
  return (size_t)u.gcount() == n;
}

static bool read_hexkey(const char* path, size_t expect, std::vector<uint8_t>& out) {
  std::string s;
  if (!read_file_string(path, s)) { perror(path); return false; }
  /* strip whitespace */
  std::string t;
  for (char c : s) if (!isspace((unsigned char)c)) t += c;
  out = hex_to_bytes(t);
  if (out.size() != expect) {
    fprintf(stderr, "[!] key %s: expected %zu bytes (%zu hex chars), got %zu\n",
            path, expect, expect * 2, out.size());
    return false;
  }
  return true;
}

/* ── certificate model ─────────────────────────────────────────────── */

struct Cert {
  int                  version = CERT_VERSION;
  std::vector<uint8_t> id_D;       /* SHA3-256(pk_D) (32B) (#5a)    */
  std::vector<uint8_t> h_bin;      /* firmware hash, SHA3-256 (32B) */
  std::vector<uint8_t> d_G;        /* CFG file digest (32B)         */
  std::vector<uint8_t> d_E;        /* evidence (report.json) digest */
  bool                 b = false;  /* vendor verdict                */
  uint64_t             issued_at = 0;
  std::vector<uint8_t> serial;     /* 16B                           */
  /* #6: binds the cert to a specific listing / transaction / verifier
   * session = SHA3-256(ctx string), or 32 zero bytes when unbound.  A
   * marketplace can require a match so a valid cert cannot be replayed
   * onto a different listing within its freshness window. */
  std::vector<uint8_t> ctx_id;     /* 32B                           */
  std::vector<uint8_t> sig_V;      /* Ed25519 over canonical (64B)  */
};

/* Canonical byte string that sigma_V signs.  MUST be identical between
 * create and verify: id_D || h_bin || d_G || d_E || b || issued_at(LE) ||
 * serial.  Fixed layout, no JSON ambiguity. */
static std::vector<uint8_t> cert_canonical(const Cert& c) {
  std::vector<uint8_t> m;
  auto put = [&](const std::vector<uint8_t>& v) {
    m.insert(m.end(), v.begin(), v.end());
  };
  put(c.id_D);
  put(c.h_bin);
  put(c.d_G);
  put(c.d_E);
  m.push_back(c.b ? 1 : 0);
  for (int i = 0; i < 8; i++) m.push_back((uint8_t)((c.issued_at >> (8 * i)) & 0xff));
  put(c.serial);
  put(c.ctx_id);   /* (#6) bind listing / transaction / session */
  return m;
}

static std::string cert_to_json(const Cert& c) {
  using namespace json11;
  Json j = Json::object {
    { "type",      "vendor-signed-certificate" },
    { "version",   c.version },
    { "id_D",      bytes_to_hex(c.id_D.data(), c.id_D.size()) },
    { "h_bin",     bytes_to_hex(c.h_bin.data(), c.h_bin.size()) },
    { "d_G",       bytes_to_hex(c.d_G.data(), c.d_G.size()) },
    { "d_E",       bytes_to_hex(c.d_E.data(), c.d_E.size()) },
    { "b",         c.b },
    { "issued_at", (double)c.issued_at },
    { "serial",    bytes_to_hex(c.serial.data(), c.serial.size()) },
    { "ctx_id",    bytes_to_hex(c.ctx_id.data(), c.ctx_id.size()) },
    { "sig_V",     bytes_to_hex(c.sig_V.data(), c.sig_V.size()) },
  };
  return j.dump();
}

static bool cert_from_json(const std::string& text, Cert& c, std::string& err) {
  using namespace json11;
  Json j = Json::parse(text, err);
  if (!err.empty()) return false;
  c.version   = j["version"].int_value();
  c.id_D      = hex_to_bytes(j["id_D"].string_value());
  c.h_bin     = hex_to_bytes(j["h_bin"].string_value());
  c.d_G       = hex_to_bytes(j["d_G"].string_value());
  c.d_E       = hex_to_bytes(j["d_E"].string_value());
  c.b         = j["b"].bool_value();
  c.issued_at = (uint64_t)j["issued_at"].number_value();
  c.serial    = hex_to_bytes(j["serial"].string_value());
  c.ctx_id    = hex_to_bytes(j["ctx_id"].string_value());
  c.sig_V     = hex_to_bytes(j["sig_V"].string_value());
  if (c.id_D.size() != IDD_SIZE || c.h_bin.size() != HASH_SIZE ||
      c.d_G.size()  != HASH_SIZE || c.d_E.size()  != HASH_SIZE ||
      c.serial.size() != SERIAL_SIZE || c.ctx_id.size() != HASH_SIZE ||
      c.sig_V.size() != SIG_SIZE) {
    err = "certificate field has wrong length";
    return false;
  }
  return true;
}

/* ── predicate Valid(E) ────────────────────────────────────────────── */

struct Evidence {
  std::vector<uint8_t> id_D;            /* SHA3-256(pk_D) (32B) (#5a) */
  std::vector<uint8_t> cfg_binary_hash; /* cfg.binary_hash (32B)  */
  std::vector<uint8_t> d_G;             /* sha3-256(cfg.json)     */
  std::vector<uint8_t> d_E;             /* sha3-256(report.json)  */
  bool sigs_ok   = false;               /* (a) chain             */
  bool cfg_valid = false;               /* (b)+(c) == verdict VALID */
  CfgVerdict cfg_verdict = CfgVerdict::INCONCLUSIVE;  /* three-valued (#4) */
  std::string cfg_reason;               /* why, when INCONCLUSIVE */
  uint32_t agg_alert = 0;               /* (d) drift             */
  bool nonce_checked = false;           /* freshness enforced?   (#1) */
  bool nonce_ok = true;                  /* echoed == issued nonce */
  bool meas_checked = false;             /* SM/enclave allowlist enforced? (#3) */
  bool meas_ok = true;                   /* measured build on allowlist    */
  /* A certificate may only be issued VALID when the evidence is
   * authentic, fresh, from an allowlisted SM/enclave build, drift-free,
   * AND the trace verdict is VALID -- an INCONCLUSIVE (fail-closed) or
   * INVALID trace, a stale nonce, or an untrusted SM must not mint
   * b=True. */
  bool ok() const {
    return sigs_ok && cfg_valid && agg_alert == 0 &&
           nonce_checked && nonce_ok && meas_checked && meas_ok;
  }
};

/* Membership test for a measurement allowlist (#3). */
static bool hash_in(const std::vector<std::vector<uint8_t>>& list,
                    const uint8_t* h, size_t n) {
  for (const auto& e : list)
    if (e.size() == n && std::memcmp(e.data(), h, n) == 0) return true;
  return false;
}

/* All verifier-side policy for evaluating Valid(E): freshness challenge,
 * fail-closed Trace Contract, and SM/enclave measurement allowlists. */
struct VerifyPolicy {
  const uint8_t* expect_nonce = nullptr;
  TraceContract  contract;
  std::vector<std::vector<uint8_t>> sm_allow;
  std::vector<std::vector<uint8_t>> enc_allow;
};

static void parse_allowlists(int argc, char** argv,
                             std::vector<std::vector<uint8_t>>& sm_allow,
                             std::vector<std::vector<uint8_t>>& enc_allow) {
  for (int i = 0; i < argc; i++) {
    if (!std::strcmp(argv[i], "--sm-allowlist") && i + 1 < argc) {
      auto v = hex_to_bytes(argv[i + 1]);
      if (v.size() != MEAS_SIZE) {
        fprintf(stderr, "[!] --sm-allowlist must be %zu bytes\n", MEAS_SIZE);
        exit(1);
      }
      sm_allow.push_back(std::move(v));
    } else if (!std::strcmp(argv[i], "--enclave-allowlist") && i + 1 < argc) {
      auto v = hex_to_bytes(argv[i + 1]);
      if (v.size() != MEAS_SIZE) {
        fprintf(stderr, "[!] --enclave-allowlist must be %zu bytes\n", MEAS_SIZE);
        exit(1);
      }
      enc_allow.push_back(std::move(v));
    }
  }
}

/* Build the fail-closed Trace Contract (#4) from optional CLI flags. */
static TraceContract parse_contract(int argc, char** argv) {
  TraceContract c;
  for (int i = 0; i < argc; i++) {
    if (!std::strcmp(argv[i], "--min-branches") && i + 1 < argc)
      c.min_checked = (uint32_t)strtoul(argv[i + 1], nullptr, 0);
    else if (!std::strcmp(argv[i], "--min-frames") && i + 1 < argc)
      c.min_frames = (uint32_t)strtoul(argv[i + 1], nullptr, 0);
    else if (!std::strcmp(argv[i], "--max-dropped") && i + 1 < argc)
      c.max_dropped = strtoull(argv[i + 1], nullptr, 0);
    else if (!std::strcmp(argv[i], "--max-skip-ratio") && i + 1 < argc)
      c.max_skip_ratio = strtod(argv[i + 1], nullptr);
    else if (!std::strcmp(argv[i], "--reject-ring-saturated"))
      c.reject_ring_saturated = true;
    else if (!std::strcmp(argv[i], "--max-unobserved") && i + 1 < argc)
      c.max_unobserved = strtoull(argv[i + 1], nullptr, 0);
  }
  return c;
}

/* Load E (report.json), cfg.json and the binary; evaluate the four
 * conjuncts of Valid and fill identity/digest fields.  Returns false
 * only on I/O / parse errors (a failed verdict still returns true with
 * ev.ok() == false). */
static bool evaluate_validity(const char* report_path, const char* cfg_path,
                              const char* binary_path, const uint8_t* dev_pubkey,
                              const VerifyPolicy& pol,
                              Evidence& ev, std::string& err) {
  std::string report_text;
  if (!read_file_string(report_path, report_text)) { err = "cannot read report"; return false; }

  Report report;
  report.fromJson(report_text);
  ev.sigs_ok = report.checkSignaturesOnly(dev_pubkey) != 0;

  /* id_D (#5a): bind the certificate to the DEVICE via SHA3-256(pk_D),
   * not the SM measurement.  NB: the prototype uses a shared TEST device
   * key, so id_D is identical across instances here -- true
   * device-uniqueness needs per-device key provisioning (thesis §5/§6
   * limitation). */
  ev.id_D.resize(IDD_SIZE);
  sha3_256(dev_pubkey, VK_SIZE, ev.id_D.data());

  /* Measurement allowlist (#3): the signature chain alone does not prove
   * the SM / monitor-enclave are vendor-approved builds; a tampered SM
   * can sign a self-consistent chain with its own keys.  These use the
   * 64-byte SM/enclave measurements, distinct from the 32-byte id_D. */
  byte* sm = report.getSmHash();
  byte* eh = report.getEnclaveHash();
  /* Both measured components are trust roots.  Supplying only one
   * allowlist must not silently treat the other component as trusted. */
  ev.meas_checked = !pol.sm_allow.empty() && !pol.enc_allow.empty();
  if (ev.meas_checked) {
    bool sm_ok = hash_in(pol.sm_allow, sm, MEAS_SIZE);
    bool eh_ok = hash_in(pol.enc_allow, eh, MEAS_SIZE);
    ev.meas_ok = sm_ok && eh_ok;
  }

  const void* data  = report.getDataSection();
  size_t      dsize = report.getDataSize();
  if (!data || dsize < sizeof(struct monitor_report)) { err = "data section too small"; return false; }
  const auto* mr = static_cast<const struct monitor_report*>(data);
  if (mr->magic != MONITOR_REPORT_MAGIC) { err = "bad monitor_report magic"; return false; }

  /* Freshness (#1): the echoed nonce must equal the verifier-issued
   * challenge, else the evidence may be a replay of an older capture. */
  if (pol.expect_nonce) {
    ev.nonce_checked = true;
    ev.nonce_ok = std::memcmp(pol.expect_nonce, mr->nonce, 32) == 0;
  }

  uint32_t fc = mr->frame_count > MONITOR_FRAMES_MAX ? MONITOR_FRAMES_MAX : mr->frame_count;
  for (uint32_t f = 0; f < fc; f++) ev.agg_alert |= mr->frames[f].alert_flags;

  Cfg cfg;
  std::string cfg_err;
  if (!load_cfg(cfg_path, cfg, cfg_err)) { err = "cannot load CFG: " + cfg_err; return false; }
  ev.cfg_binary_hash = cfg.binary_hash;

  std::vector<uint8_t> binary;
  if (!read_file_bytes(binary_path, binary)) { err = "cannot read binary"; return false; }

  /* check_trace folds (b) binary-hash-vs-cfg and (c) trace-subset-of-CFG
   * into a three-valued verdict; the Trace Contract (#4) can further
   * downgrade a VALID to INCONCLUSIVE when coverage is too thin. */
  auto res = check_trace(*mr, cfg, binary);
  apply_trace_contract(res, pol.contract);
  ev.cfg_verdict = res.verdict;
  ev.cfg_valid   = (res.verdict == CfgVerdict::VALID);
  ev.cfg_reason  = res.inconclusive_reason;

  /* digests for the certificate / re-measurement binding */
  std::string cfg_text;
  read_file_string(cfg_path, cfg_text);
  ev.d_G.resize(HASH_SIZE); sha3_256(cfg_text.data(), cfg_text.size(), ev.d_G.data());
  ev.d_E.resize(HASH_SIZE); sha3_256(report_text.data(), report_text.size(), ev.d_E.data());
  return true;
}

static void print_validity(const Evidence& ev) {
  const char* cfg_state =
      ev.cfg_verdict == CfgVerdict::VALID        ? "OK"
    : ev.cfg_verdict == CfgVerdict::INVALID      ? "FAIL（CFI違反）"
    :                                              "INCONCLUSIVE（証拠不足・fail-closed）";
  printf("  (a) 証拠の真正性 (sigma_D chain)     : %s\n", ev.sigs_ok ? "OK" : "FAIL");
  printf("  (a') ノンス鮮度                      : %s\n",
         !ev.nonce_checked ? "未検証（--expect-nonce 省略）"
                           : (ev.nonce_ok ? "OK" : "MISMATCH（STALE/REPLAY）"));
  printf("  (a'') SM/Enclave measurement allowlist: %s\n",
         !ev.meas_checked ? "未検証（--sm/--enclave-allowlist 省略）"
                          : (ev.meas_ok ? "OK" : "MISMATCH（非承認ビルド）"));
  printf("  (b)(c) ファーム同一性 + CFG整合性     : %s\n", cfg_state);
  if (ev.cfg_verdict == CfgVerdict::INCONCLUSIVE && !ev.cfg_reason.empty())
    printf("      └ %s\n", ev.cfg_reason.c_str());
  printf("  (d) CTR設定ドリフト無し              : %s\n", ev.agg_alert == 0 ? "OK" : "ALERT");
}

/* ── dev pubkey resolution ─────────────────────────────────────────── */

static const uint8_t* resolve_dev_pubkey(int argc, char** argv,
                                         std::vector<uint8_t>& storage) {
  for (int i = 0; i < argc; i++) {
    if (std::strcmp(argv[i], "--dev-pubkey") == 0 && i + 1 < argc) {
      storage = hex_to_bytes(argv[i + 1]);
      if (storage.size() != VK_SIZE) {
        fprintf(stderr, "[!] --dev-pubkey must be %zu bytes\n", VK_SIZE);
        exit(1);
      }
      return storage.data();
    }
  }
  return _sanctum_dev_public_key;   /* test device key default */
}

/* Resolve the verifier-issued nonce (#1) from --expect-nonce; returns
 * nullptr when absent, in which case freshness is not enforced. */
static const uint8_t* resolve_expect_nonce(int argc, char** argv,
                                           std::vector<uint8_t>& storage) {
  for (int i = 0; i < argc; i++) {
    if (std::strcmp(argv[i], "--expect-nonce") == 0 && i + 1 < argc) {
      storage = hex_to_bytes(argv[i + 1]);
      if (storage.size() != 32) {
        fprintf(stderr, "[!] --expect-nonce must be 32 bytes (64 hex chars)\n");
        exit(1);
      }
      return storage.data();
    }
  }
  return nullptr;
}

/* ── subcommands ───────────────────────────────────────────────────── */

static int cmd_keygen(int argc, char** argv) {
  if (argc < 4) { fprintf(stderr, "usage: %s keygen <vendor_sk.hex> <vendor_vk.hex>\n", argv[0]); return 1; }
  uint8_t seed[SEED_SIZE], pk[VK_SIZE], sk[SK_SIZE];
  if (!fill_random(seed, SEED_SIZE)) { fprintf(stderr, "[!] RNG seed failed\n"); return 1; }
  ed25519_create_keypair(pk, sk, seed);
  std::ofstream skf(argv[2]), vkf(argv[3]);
  if (!skf || !vkf) { perror("open key file"); return 1; }
  /* The orlp/ed25519 public key is not recoverable from the 64-byte
   * expanded secret key, and ed25519_sign() needs both.  Store pk||sk
   * (96B) in the secret file so `create` can sign with a single file. */
  std::vector<uint8_t> kp;
  kp.insert(kp.end(), pk, pk + VK_SIZE);
  kp.insert(kp.end(), sk, sk + SK_SIZE);
  skf << bytes_to_hex(kp.data(), kp.size()) << "\n";
  vkf << bytes_to_hex(pk, VK_SIZE) << "\n";
  printf("vendor keypair generated:\n  sk -> %s\n  vk -> %s\n", argv[2], argv[3]);
  printf("  vk (hex): %s\n", bytes_to_hex(pk, VK_SIZE).c_str());
  return 0;
}

static int cmd_create(int argc, char** argv) {
  if (argc < 6) {
    fprintf(stderr,
      "usage: %s create <report.json> <cfg.json> <binary> <vendor_sk.hex>"
      " [-o cert.json] [--dev-pubkey <hex>]\n", argv[0]);
    return 1;
  }
  const char* report_path = argv[2];
  const char* cfg_path    = argv[3];
  const char* binary_path = argv[4];
  const char* sk_path     = argv[5];
  const char* out_path    = "cert.json";
  const char* ctx_str     = nullptr;   /* #6: listing/txn/session id */
  for (int i = 6; i < argc; i++) {
    if (std::strcmp(argv[i], "-o") == 0 && i + 1 < argc) out_path = argv[++i];
    else if (std::strcmp(argv[i], "--ctx") == 0 && i + 1 < argc) ctx_str = argv[++i];
  }

  std::vector<uint8_t> dev_storage;
  const uint8_t* dev_pubkey = resolve_dev_pubkey(argc, argv, dev_storage);
  /* secret file is pk(32) || sk(64) as written by `keygen`. */
  std::vector<uint8_t> kp;
  if (!read_hexkey(sk_path, VK_SIZE + SK_SIZE, kp)) return 1;
  std::vector<uint8_t> pk(kp.begin(), kp.begin() + VK_SIZE);
  std::vector<uint8_t> sk(kp.begin() + VK_SIZE, kp.end());

  printf("=== CreateVendorSignedCertificate ===\n");
  printf("判定述語 Valid(E) の評価:\n");
  VerifyPolicy pol;
  pol.contract = parse_contract(argc, argv);
  std::vector<uint8_t> nonce_storage;
  pol.expect_nonce = resolve_expect_nonce(argc, argv, nonce_storage);
  parse_allowlists(argc, argv, pol.sm_allow, pol.enc_allow);
  Evidence ev;
  std::string err;
  if (!evaluate_validity(report_path, cfg_path, binary_path, dev_pubkey,
                         pol, ev, err)) {
    fprintf(stderr, "[!] %s\n", err.c_str());
    return 2;
  }
  print_validity(ev);

  Cert c;
  c.version   = CERT_VERSION;
  c.id_D      = ev.id_D;
  c.h_bin     = ev.cfg_binary_hash;   /* vendor reference = CFG's binary hash */
  c.d_G       = ev.d_G;
  c.d_E       = ev.d_E;
  c.b         = ev.ok();
  c.issued_at = (uint64_t)time(nullptr);
  c.serial.resize(SERIAL_SIZE);
  if (!fill_random(c.serial.data(), SERIAL_SIZE)) { fprintf(stderr, "[!] RNG failed\n"); return 1; }
  /* #6: bind to a listing/transaction/session, or leave 32 zero bytes. */
  c.ctx_id.assign(HASH_SIZE, 0);
  if (ctx_str) sha3_256(ctx_str, std::strlen(ctx_str), c.ctx_id.data());

  std::vector<uint8_t> msg = cert_canonical(c);
  c.sig_V.resize(SIG_SIZE);
  ed25519_sign(c.sig_V.data(), msg.data(), msg.size(), pk.data(), sk.data());

  std::ofstream of(out_path);
  if (!of) { perror(out_path); return 1; }
  of << cert_to_json(c) << "\n";

  printf("\n判定値 b = %s\n", c.b ? "True（正規）" : "False（非正規）");
  if (!c.b) {
    if (ev.nonce_checked && !ev.nonce_ok)
      printf("  → ノンス不一致（STALE/REPLAY）: 鮮度検査に失敗\n");
    if (ev.meas_checked && !ev.meas_ok)
      printf("  → SM/Enclave measurement が allowlist に無い（非承認ビルド）\n");
    if (ev.cfg_verdict == CfgVerdict::INCONCLUSIVE)
      printf("  → 証拠不足（INCONCLUSIVE）につき正規証明書は発行しない（fail-closed）\n");
    else if (ev.cfg_verdict == CfgVerdict::INVALID)
      printf("  → CFI違反（INVALID）を検出\n");
  }
  printf("証明書を発行: %s\n", out_path);
  printf("  id_D (SHA3-256 of pk_D): %s...\n", bytes_to_hex(c.id_D.data(), 8).c_str());
  printf("  h_bin               : %s\n", bytes_to_hex(c.h_bin.data(), c.h_bin.size()).c_str());
  printf("  serial              : %s\n", bytes_to_hex(c.serial.data(), c.serial.size()).c_str());
  return c.b ? 0 : 5;
}

/* shared sigma_V check used by verify and remeasure */
static bool check_cert_signature(const Cert& c, const std::vector<uint8_t>& vk) {
  std::vector<uint8_t> msg = cert_canonical(c);
  return ed25519_verify(c.sig_V.data(), msg.data(), msg.size(), vk.data()) != 0;
}

/* Used-serial store (#6): one hex serial per line.  A given certificate
 * serial may be accepted only once, so a valid cert cannot be re-submitted
 * to another listing within its freshness window. */
static bool serial_store_check(const char* path, const std::string& serial_hex,
                               bool& already) {
  already = false;
  std::ifstream in(path);
  if (in) {
    std::string line;
    while (std::getline(in, line)) {
      while (!line.empty() &&
             (line.back() == '\n' || line.back() == '\r' || line.back() == ' '))
        line.pop_back();
      if (line == serial_hex) { already = true; return true; }
    }
  }
  return true;   /* absent (or new file); caller records it on accept */
}

static bool serial_store_record(const char* path, const std::string& serial_hex) {
  std::ofstream out(path, std::ios::app);
  if (!out) return false;
  out << serial_hex << "\n";
  return true;
}

static int cmd_verify(int argc, char** argv) {
  if (argc < 4) {
    fprintf(stderr,
      "usage: %s verify <cert.json> <vendor_vk.hex>"
      " [--expect-ctx <str>] [--max-age <sec>] [--serial-store <path>]\n",
      argv[0]);
    return 1;
  }
  std::string text;
  if (!read_file_string(argv[2], text)) { perror(argv[2]); return 1; }
  Cert c; std::string err;
  if (!cert_from_json(text, c, err)) { fprintf(stderr, "[!] %s\n", err.c_str()); return 1; }
  std::vector<uint8_t> vk;
  if (!read_hexkey(argv[3], VK_SIZE, vk)) return 1;

  const char* expect_ctx   = nullptr;   /* #6 */
  const char* serial_store = nullptr;   /* #6 */
  long        max_age      = -1;        /* #6, seconds; <0 = unbounded */
  for (int i = 4; i < argc; i++) {
    if (!std::strcmp(argv[i], "--expect-ctx") && i + 1 < argc)
      expect_ctx = argv[++i];
    else if (!std::strcmp(argv[i], "--max-age") && i + 1 < argc)
      max_age = strtol(argv[++i], nullptr, 0);
    else if (!std::strcmp(argv[i], "--serial-store") && i + 1 < argc)
      serial_store = argv[++i];
  }

  printf("=== VerifyCertificate ===\n");
  bool sig_ok = check_cert_signature(c, vk);
  printf("  ベンダー署名 sigma_V : %s\n", sig_ok ? "VALID" : "INVALID");
  printf("  判定値 b            : %s\n", c.b ? "True" : "False");

  time_t now = time(nullptr);
  long age = (long)now - (long)c.issued_at;
  printf("  発行時刻            : %lld (経過 %ld 秒)\n", (long long)c.issued_at, age);
  bool fresh  = age >= -300;                        /* not from the far future */
  bool age_ok = (max_age < 0) || (age <= max_age);  /* #6 upper age bound */
  if (max_age >= 0)
    printf("  有効期間            : %s (max-age %ld 秒)\n",
           age_ok ? "OK" : "EXPIRED", max_age);

  /* #6: context binding -- reject a cert replayed onto another listing. */
  bool ctx_ok = true;
  if (expect_ctx) {
    uint8_t want[HASH_SIZE];
    sha3_256(expect_ctx, std::strlen(expect_ctx), want);
    ctx_ok = (c.ctx_id.size() == HASH_SIZE) &&
             std::memcmp(want, c.ctx_id.data(), HASH_SIZE) == 0;
    printf("  ctx束縛              : %s\n",
           ctx_ok ? "OK" : "MISMATCH（別出品/取引への使い回し）");
  }

  /* #6: serial replay -- accept a given serial only once. */
  bool serial_ok = true, serial_seen = false;
  std::string serial_hex = bytes_to_hex(c.serial.data(), c.serial.size());
  if (serial_store) {
    if (!serial_store_check(serial_store, serial_hex, serial_seen)) {
      fprintf(stderr, "[!] cannot read serial store %s\n", serial_store);
      return 1;
    }
    serial_ok = !serial_seen;
    printf("  serial使用済み管理    : %s\n",
           serial_ok ? "未使用" : "使用済み（REPLAY）");
  }

  printf("\n=== 結論 ===\n");
  if (sig_ok && c.b && fresh && age_ok && ctx_ok && serial_ok) {
    if (serial_store) serial_store_record(serial_store, serial_hex);  /* consume */
    printf("RESULT: 証明書 VALID — ベンダーがデバイスを正規と認証している\n");
    return 0;
  }
  printf("RESULT: 証明書 REJECTED%s%s%s%s%s%s\n",
         sig_ok    ? "" : "（署名不正）",
         c.b       ? "" : "（判定 False）",
         fresh     ? "" : "（発行時刻が未来）",
         age_ok    ? "" : "（有効期限切れ）",
         ctx_ok    ? "" : "（ctx不一致）",
         serial_ok ? "" : "（serial使用済み）");
  return 6;
}

static int cmd_remeasure(int argc, char** argv) {
  if (argc < 7) {
    fprintf(stderr,
      "usage: %s remeasure <cert.json> <report'.json> <cfg.json> <binary>"
      " <vendor_vk.hex> [--dev-pubkey <hex>]\n", argv[0]);
    return 1;
  }
  const char* cert_path   = argv[2];
  const char* report_path = argv[3];
  const char* cfg_path    = argv[4];
  const char* binary_path = argv[5];
  const char* vk_path     = argv[6];

  std::string cert_text;
  if (!read_file_string(cert_path, cert_text)) { perror(cert_path); return 1; }
  Cert c; std::string err;
  if (!cert_from_json(cert_text, c, err)) { fprintf(stderr, "[!] %s\n", err.c_str()); return 1; }
  std::vector<uint8_t> vk;
  if (!read_hexkey(vk_path, VK_SIZE, vk)) return 1;
  std::vector<uint8_t> dev_storage;
  const uint8_t* dev_pubkey = resolve_dev_pubkey(argc, argv, dev_storage);

  printf("=== CFlogReMeasurement ===\n");

  /* (1) VerifyCertificate on the certificate itself. */
  bool cert_sig = check_cert_signature(c, vk);
  printf("  [1] 証明書署名 sigma_V + 判定値 b   : %s\n",
         (cert_sig && c.b) ? "OK" : "FAIL");

  /* (2) re-evaluate Valid on the FRESH evidence E'. */
  VerifyPolicy pol;
  pol.contract = parse_contract(argc, argv);
  std::vector<uint8_t> nonce_storage;
  pol.expect_nonce = resolve_expect_nonce(argc, argv, nonce_storage);
  parse_allowlists(argc, argv, pol.sm_allow, pol.enc_allow);
  Evidence ev;
  if (!evaluate_validity(report_path, cfg_path, binary_path, dev_pubkey,
                         pol, ev, err)) {
    fprintf(stderr, "[!] %s\n", err.c_str());
    return 2;
  }
  printf("  [2] 新証拠 E' の判定述語 Valid(E'):\n");
  print_validity(ev);

  /* (3) same-device identity: id_D' == cert.id_D */
  bool same_dev = ev.id_D == c.id_D;
  printf("  [3] 同一デバイス性 (id_D一致)        : %s\n", same_dev ? "OK" : "FAIL");

  /* (4a) firmware invariance: cfg reference matches the certified one,
   *      and the device's binary matches that reference (folded into
   *      ev.cfg_valid via check_trace). */
  bool same_fw  = ev.cfg_binary_hash == c.h_bin;
  printf("  [4] ファーム不変性 (h_bin一致)       : %s\n", same_fw ? "OK" : "FAIL");

  /* (4b) same CFG reference the vendor used. */
  bool same_cfg = ev.d_G == c.d_G;
  printf("  [-] CFG参照一致 (d_G一致)            : %s\n", same_cfg ? "OK" : "WARN（CFGが異なる）");

  bool pass = cert_sig && c.b && ev.ok() && same_dev && same_fw && same_cfg;

  printf("\n=== 結論 ===\n");
  if (pass) {
    printf(
      "RESULT: 再測定 PASS — デバイスは証明書発行時と同じ正規クラスにある\n"
      "  （同一デバイス・同一ファームウェア・CFG整合）\n");
    return 0;
  }
  printf(
    "RESULT: *** 再測定 FAIL — 現状が証明書の正規クラスと一致しない ***\n");
  if (ev.nonce_checked && !ev.nonce_ok)
    printf("  → ノンス不一致（STALE/REPLAY）: 鮮度検査に失敗\n");
  if (ev.meas_checked && !ev.meas_ok)
    printf("  → SM/Enclave measurement が allowlist に無い（非承認ビルド）\n");
  if (ev.cfg_verdict == CfgVerdict::INVALID)
    printf("  → ランタイム制御フロー逸脱（CFI違反）\n");
  else if (ev.cfg_verdict == CfgVerdict::INCONCLUSIVE)
    printf("  → 証拠不足（INCONCLUSIVE・fail-closed）: %s\n",
           ev.cfg_reason.empty() ? "Trace Contract 未達" : ev.cfg_reason.c_str());
  if (!same_fw)      printf("  → ファームウェアが証明書発行時と異なる\n");
  if (!same_dev)     printf("  → 別デバイスの証拠（証明書の移植）\n");
  return 7;
}

int main(int argc, char* argv[]) {
  if (argc < 2) {
    fprintf(stderr,
      "usage: %s <keygen|create|verify|remeasure> ...\n"
      "  keygen    <vendor_sk.hex> <vendor_vk.hex>\n"
      "  create    <report.json> <cfg.json> <binary> <vendor_sk.hex> [-o cert.json]\n"
      "              [--dev-pubkey <hex>] [--ctx <str>] [--expect-nonce <hex>]\n"
      "              [--sm-allowlist <hex>] [--enclave-allowlist <hex>]\n"
      "              [--min-branches N] [--max-dropped N] [--reject-ring-saturated]\n"
      "  verify    <cert.json> <vendor_vk.hex>\n"
      "              [--expect-ctx <str>] [--max-age <sec>] [--serial-store <path>]\n"
      "  remeasure <cert.json> <report'.json> <cfg.json> <binary> <vendor_vk.hex>\n"
      "              [--dev-pubkey <hex>] [--expect-nonce <hex>] [allowlist/contract flags]\n",
      argv[0]);
    return 1;
  }
  const std::string sub = argv[1];
  if (sub == "keygen")    return cmd_keygen(argc, argv);
  if (sub == "create")    return cmd_create(argc, argv);
  if (sub == "verify")    return cmd_verify(argc, argv);
  if (sub == "remeasure") return cmd_remeasure(argc, argv);
  fprintf(stderr, "unknown subcommand: %s\n", sub.c_str());
  return 1;
}
