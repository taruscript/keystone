# Resale-CFA v2: CTR transaction over a measured Keystone diagnostic enclave

Status: design + executable protocol model

Target: RV64, RISC-V Smctr/Ssctr 1.0, Keystone Security Monitor

Security rule: `PASS` is allowed only for fresh, complete evidence. Missing
evidence is `INCONCLUSIVE`, never clean.

## 0. 要約

中古端末について後から証明できるのは「過去に一度も改ざんされなかった」
ことではなく、**検査時点の規定診断がベンダー基準に適合したこと**である。
そこで本設計は改ざん方法を列挙せず、次の観測可能な差を生じる改ざんだけを
スコープにする。

- boot/SM/診断 enclave の measurement が許可値から変わる
- 規定入力で実行した診断の完全な CTR 列が許可 trace から変わる
- 診断結果の digest が許可値から変わる
- replay、CTR overflow、capture 中断などにより完全性を証明できなくなる

旧案の通常 Linux process に対する PID/`satp` sampling は用いない。代わりに、
vendor が測定済みの有限な診断 eapp を Keystone enclave 内で実行し、SM だけが
`BEGIN -> DRAIN/CHECKPOINT -> END_AND_ATTEST` という一回限りの CTR
transaction を管理する。
fresh nonce は `BEGIN` より前に session へ束縛し、不完全な記録は必ず
`INCONCLUSIVE` とする。

購入時と購入後は異なる fresh nonce を使う一方、同一の vendor 署名済み
`policy_hash`、`workload_id`、device identity で再測定する。両方が `PASS`
なら「各検査時点で同じ端末が同じ基準に適合した」と言える。ただし、検査間に
改ざんして元に戻す攻撃、診断が通らない dormant modification、許可 control
flow と結果を保つ data-only attack、前所有者の過去の利用履歴は保証しない。

## 1. What this design claims

This design does **not** try to identify every possible way a previous owner
could tamper with a device. It defines the in-scope threat by an observable
effect:

> A tampering attempt is in scope when, at inspection time, it changes an
> approved boot/enclave measurement, the complete CTR record of the prescribed
> diagnostic workload, or the workload's approved result.

For a vendor-signed policy `P`, prescribed workload `W`, and fresh verifier
nonce `n`, evidence is accepted only when:

```text
Accept(E, P, W, n) =
    SignatureChainOK
  ∧ FreshNonce(E, n)
  ∧ DeviceBound(E)
  ∧ PolicyBound(E, P, W)
  ∧ ApprovedMeasurements(E, P)
  ∧ CompleteCtrTransaction(E)
  ∧ TraceDigest(E) ∈ P.allowed_trace_digests
  ∧ OutputDigest(E) ∈ P.allowed_output_digests
```

The purchase-time check and every post-purchase check use the **same exact
`policy_hash` and `workload_id`**, but a new nonce.

`FreshNonce` means more than “not seen before.” The verifier keeps each
challenge in a pending table with a short expiry, accepts exactly one report,
and atomically consumes the entry on the first verification attempt (including
an invalid attempt). A nonce from an expired, unsolicited, or already consumed
challenge is never accepted. The device does not need a trusted clock for this
check; verifier receipt time closes the freshness window.

This supports the following claim:

> At each cited inspection time, this same physical device executed the
> vendor-approved diagnostic under the same vendor policy, and the complete
> measured transaction matched an approved behavior.

It does not support either of these stronger claims:

- The device was never tampered with between two inspections.
- A present-day inspection proves how the previous owner used the device in
  the past.

Those claims require a continuously protected log, an anti-rollback counter,
and an external anchor that existed during the period being claimed.

## 2. Why the previous design is not the base of v2

The current `monitor-rop` prototype observes a normal Linux process through a
per-`satp` sampling ring. Its own security audit documents several unresolved
problems:

- PID-to-`satp` and watch/freeze control originate in the untrusted host.
- `satp` is not a trusted process identity; a malicious OS can change PTEs
  under one page-table root or reuse the root.
- A nonce is bound when an old snapshot is reported, not when capture starts.
- A small circular sampling window cannot prove that no attack frame was
  overwritten.
- CTR is per-hart, while the prototype's saved state is shared and lacks a
  complete per-hart sequence.
- Mapping/code measurement and CTR capture are not atomic.

See [`cfa-security-audit.md`](./cfa-security-audit.md). Those are structural
problems for an untrusted external process, not bugs that a larger ring or a
more permissive CFG checker fixes.

v2 therefore changes the measured subject:

- **old**: an arbitrary U-mode Linux process selected by PID/`satp`;
- **v2**: a vendor-measured, single-hart diagnostic eapp inside a Keystone
  enclave.

The host remains only an untrusted transport. It cannot select the measured
address space, start or freeze a CTR session, or provide a previously captured
frame.

## 3. Threat model

### 3.1 Adversary

The previous owner may:

- replace or modify normal storage, the OS, applications, configuration, and
  persistent data;
- obtain root and execute arbitrary U/S-mode software;
- send arbitrary messages to the host and diagnostic enclave;
- reboot or power off the device;
- suppress, reorder, replace, or replay reports;
- try an old policy, firmware, sealed blob, or valid report;
- substitute a clean donor device;
- induce CTR overflow or interrupt the diagnostic to avoid a decision;
- perform ROP/JOP or modify control data in code exercised by the diagnostic.

### 3.2 Trusted computing base

The minimal TCB is:

- immutable boot ROM and the manufacturer trust anchor;
- a per-device attestation key unavailable outside the boot/SM trust boundary;
- CPU retirement behavior, CTR hardware, PMP, Smstateen, and either IOPMP/IOMMU
  isolation of EPM or trusted quiescence of every DMA-capable bus master;
- an allowlisted Keystone SM;
- an allowlisted diagnostic runtime/eapp;
- the vendor policy signing key;
- the verifier's nonce generator, trusted copy of the policy, and current
  vendor revocation/SVN metadata;
- an anti-rollback NVM counter or online ledger only when rollback/continuous
  history is claimed.

Keystone's test key in `bootrom/test_dev_key.h` is not a production device
identity. Production evaluation requires a unique hardware-protected key.

### 3.3 Out of scope

- compromise of boot ROM, the device key, CPU retirement logic, CTR, PMP, or
  the allowlisted SM;
- invasive physical attacks, key extraction, fault injection, and side
  channels;
- denial of service (it results in no `PASS`);
- data-only attacks that preserve all observed control transfers and approved
  output;
- COOP/mimicry that stays in the exact approved trace language;
- dormant modifications not exercised by the prescribed workload;
- peripherals, analog damage, wear, or sensors not covered by the workload;
- temporary tampering that is completely restored before every inspection;
- historical claims about operation before protected evidence existed.

### 3.4 Trusted I/O boundary

A measured diagnostic enclave does not automatically make its observations of
the rest of the device trustworthy. If storage, a sensor, or a peripheral is
read through an OCALL or an untrusted kernel driver, the previous owner can
return simulated clean data and induce a valid enclave control-flow trace.

There is also a more basic DMA requirement: hart PMP does not stop a malicious
OS from programming an independent DMA-capable device to modify enclave
memory. Even when the diagnostic uses only enclave-private inputs, the platform
must isolate EPM with IOPMP/IOMMU or place every DMA bus master in a
hardware-enforced quiescent state for the enclave lifetime. This is part of
base enclave integrity, not merely an optional peripheral-attestation feature.

The MVP therefore attests only behavior whose relevant inputs are either:

- the verifier challenge and vendor test vector already committed by
  `input_hash`;
- enclave-private state; or
- data obtained through an authenticated, SM-mediated device path.

Extending the claim to a peripheral requires exclusive MMIO/DMA assignment,
IOMMU/PMP isolation, device identity and firmware measurement, and a fresh
challenge-response path that the untrusted OS cannot emulate or redirect.
Without that path, a successful diagnostic says nothing about the peripheral,
even when the enclave trace itself is complete.

### 3.5 Non-vacuity and the target adapter

CTR over an enclave that reads only a built-in clean test vector mostly
re-attests code already protected by Keystone. It does not, by itself, inspect
the OS, storage, firmware, or physical components that make resale interesting.
The protocol core is therefore not a complete used-device detector until the
policy names at least one concrete `TargetAdapter`:

```text
TargetAdapter = {
  target identity and firmware/measurement,
  mutable state or operation being tested,
  SM-mediated authenticated command/response ABI,
  MMIO/DMA ownership and reset procedure,
  prescribed fresh workload,
  expected trace/output language
}
```

The first hardware paper/evaluation must implement one such path end to end.
A suitable initial target is a DMA-isolated MMIO diagnostic device or firmware
service with its own vendor identity, exclusively reset and assigned to the
enclave for a fresh challenge-response sequence. The evaluation then injects a
specific target modification that changes the diagnostic trace or output. A
raw OCALL proxy, or a storage hash supplied by Linux, is not a target adapter.

Until a target is selected, the executable model in this repository validates
freshness, binding, CTR completeness, and policy semantics only. It must not be
reported as evidence that arbitrary resale-device modifications are detected.

## 4. MVP restrictions

The first implementation deliberately supports only:

- one enclave, one thread, and one fixed hart per capture;
- an RV64 static, non-PIE diagnostic binary with a policy-fixed virtual layout
  and measured Eyrie runtime;
- no JIT, self-modifying code, dynamic loading, signals, C++ exceptions,
  `setjmp`/`longjmp`, or user stack switching inside the measured region;
- fixed vendor test vectors;
- deterministic output and either one trace digest or a small finite set of
  explicitly allowed trace digests;
- a statically checked upper bound of `CTR depth - 1` qualified transfers
  between trusted drain points;
- a CTR implementation with record `TYPE`, a supported depth, and the required
  transfer filters. If these capabilities read back differently, capture is
  `INCONCLUSIVE`.

These restrictions avoid pretending that a 16--256-entry profiling structure
is an unlimited trace engine. The Smctr/Ssctr specification defines CTR as a
circular buffer in which old entries are overwritten when full.

## 5. Architecture

```text
                  vendor-signed PolicyBundle
                             |
 buyer/vendor verifier       | verifies policy signature
 creates fresh nonce n       v
 ┌────────────────────────────────────────────────────────────┐
 │ untrusted host / OS: transports n, workload input, report │
 └──────────────────────┬─────────────────────────────────────┘
                        |
                        v
 ┌──────────────── Keystone enclave (measured) ───────────────┐
 │ trusted runtime + diagnostic eapp                         │
 │  1. copy only the fixed-size challenge into EPM           │
 │  2. CFA_BEGIN(n, policy_hash, workload_id, input_hash)    │
 │  3. copy, validate, and hash workload input under capture │
 │  4. execute bounded diagnostic                            │
 │  5. CFA_CHECKPOINT before the CTR capacity can be reached │
 │  6. CFA_END_AND_ATTEST(output_hash, report_out)            │
 └──────────────────────┬─────────────────────────────────────┘
                        | enclave-only SBI calls
                        v
 ┌──────────────── Security Monitor (measured) ───────────────┐
 │ authenticate current enclave/eid                          │
 │ own CTR with mstateen0.CTR=0                              │
 │ clear/configure, drain in logical time order              │
 │ maintain session state, behavior hash, and transcript hash│
 │ drain on checkpoint and every enclave exit                │
 │ disable/clear CTR before untrusted execution               │
 │ inject compact CFA claim into the signed Keystone report  │
 └──────────────────────┬─────────────────────────────────────┘
                        |
                        v
 verifier: device chain + measurements + nonce + policy +
           completeness + allowed trace/output digest
```

The monitored code is not selected by an OS PID. The SM already knows the
currently running enclave and its measurement, so there is no `satp`
attribution problem and no host-controlled watch list.

## 6. CTR transaction

### 6.1 Required SM API

The following operations are callable only while the caller is the measured
enclave runtime. There is no host equivalent.

```c
int cfa_begin(const uint8_t nonce[32],
              const uint8_t policy_hash[32],
              const uint8_t workload_id[32],
              const uint8_t input_hash[32]);

int cfa_checkpoint(uint32_t checkpoint_id);

int cfa_end_and_attest(const uint8_t output_hash[32],
                       uint8_t report_out[KEYSTONE_REPORT_SIZE]);
```

The production ABI should pass pointers in enclave private memory. The SM
copies and validates the fixed-size request with the current `eid`; it never
accepts a host pointer or caller-provided device/enclave identity.

### 6.2 Begin

The measured eapp copies only one fixed-size, versioned challenge structure
into EPM before calling `CFA_BEGIN`; it does not parse or touch the untrusted
workload yet. `CFA_BEGIN` performs the following while still in M-mode:

1. reject if another session is active for the enclave or hart;
2. bind the session to current `eid`, enclave measurement, hart ID, nonce,
   policy hash, workload ID, and input hash;
3. generate a fresh `session_id` and read a trusted start counter when one is
   available;
4. verify CTR capability/configuration by write/read-back;
5. set `mstateen0.CTR=0` and `mstateen0.CSRIND=0` (bit 60; some legacy
   code uses an older draft name for this bit);
6. freeze recording, execute `SCTRCLR` to invalidate every entry and reset
   cycle/CCV state, separately write `sctrstatus.WRPTR=0` while preserving
   `FROZEN`, verify the all-invalid logical view, and create new hash contexts;
7. configure U-mode recording only, with `MTE=STE=0`, `RASEMU=0`, and
   not-taken branches enabled when required;
8. enable recording immediately before returning toward the eapp.

The nonce is therefore part of session state **before** any accepted diagnostic
control flow or untrusted workload processing is captured. A fresh nonce
cannot be attached to an older trace. After `CFA_BEGIN`, the measured
diagnostic copies the complete test vector from untrusted shared memory into
EPM, validates it, and hashes the private copy. It compares that digest with
the session's expected `input_hash` before using the input. The diagnostic may
then use only the immutable EPM copy; hashing a host buffer and reading it
again later would introduce a TOCTOU. A malformed input either produces a
complete vendor-approved rejection trace/output or no `PASS`.

### 6.3 Checkpoint and drain

At every checkpoint, and before any enclave-to-host context switch, the SM:

1. disables/freezes recording;
2. verifies that the live CTR configuration still equals the session
   configuration;
3. reads entries through the architectural logical view:
   logical entry `0` is youngest, so `N-1 .. 0` is chronological order;
4. rejects a full ring as `INCONCLUSIVE_OVERFLOW`, because WRPTR is modulo the
   selected depth and cannot distinguish exactly `depth` records from an
   overwritten history;
5. adds canonical events to the behavior hash and adds the segment header,
   boundary reason, and events to a separate protected transcript hash;
6. increments SM-owned `segment_seq` and `event_count`;
7. clears all entries and WRPTR before resuming U-mode.

Canonical event encoding is fixed-width little-endian:

```text
event = u64(source_offset)
     || u64(target_offset)
     || u32(architectural_type)
     || u32(0)
```

`source_offset` and `target_offset` are the decoded architectural PCs, after
removing `ctrsource.V` and `ctrtarget.MISP` exactly as defined by Smctr, minus
the measured enclave text base. The MVP is a fixed RV64 static image and
rejects a PC outside its signed executable-region map. `architectural_type` is
the zero-extended Smctr/E-Trace TYPE encoding. `V`, `MISP`, cycle count/CCV,
implementation-defined fields, and reserved TYPE values are not behavior
inputs. The final flags word is fixed to zero in v1; a nonzero or unknown bit
is `INCONCLUSIVE_UNSUPPORTED`. This prevents optional microarchitectural
metadata from making the vendor reference nondeterministic.

Every segment also commits to `segment_seq`, boundary reason, hart ID, and
entry count. Unknown/reserved types are `INCONCLUSIVE_UNSUPPORTED`, not
silently skipped.

The v1 boundary registry is fixed:

```text
1 = CHECKPOINT   (checkpoint_id is the eapp-supplied u32)
2 = ASYNC_EXIT   (checkpoint_id = 0)
3 = END          (checkpoint_id = 0)
```

Zero and all other values are reserved. The transcript segment header includes
`boundary_reason` followed by `checkpoint_id`; an unknown value or a nonzero
ID on a non-checkpoint boundary is `INCONCLUSIVE_UNSUPPORTED`.

The diagnostic build must prove that every possible path reaches a checkpoint
with at most `depth - 1` qualified transfers. Runtime full-ring detection is
the fail-closed backstop, not a substitute for this build-time proof.
`SISELECT=0x200+X` selects logical entry `X`, not a physical ring slot. The SM
checks all selected entries, requires one contiguous valid
(`ctrsource.V=1`) logical prefix followed only by invalid entries, accepts only
prefix lengths `0..depth-1`, then reads `(count-1)..0`. A validity hole or
valid entry after the prefix is `INCONCLUSIVE_CONFIG_DRIFT`. Writing
`sctrstatus.WRPTR/FROZEN` alone does not invalidate entries, and `SCTRCLR`
does not reset WRPTR. A new segment therefore requires both entry invalidation
and an explicit WRPTR reset in the frozen state.

### 6.4 Interrupt, exit, and resume

CTR state is per-hart. An active v2 session is pinned to its starting hart.
Migration is rejected in the MVP.

Before the SM exposes untrusted host memory or resumes the host, it drains the
active enclave segment, marks an `ASYNC_EXIT` boundary, disables recording,
and clears the hardware entries. On enclave resume it verifies the same hart
and session, starts a new empty segment, then enables U-mode recording.

This prevents host U-mode execution from contaminating the enclave trace and
preserves the shadow/automaton context across segment boundaries.
With external-trap recording disabled (`MTE=STE=0`), the U-to-M/S trap and its
return are not behavior events. The SM still commits the exit/resume as a
transcript boundary. This is why asynchronous scheduling may change
`transcript_digest` but not `trace_digest`; the control bits are read back at
each boundary and configuration drift is `INCONCLUSIVE`.

### 6.5 End and attestation

`CFA_END_AND_ATTEST` drains the last segment, seals the session, injects the
claim into a Keystone report, and copies that report to validated
enclave-private output memory in one M-mode operation. There is no intervening
U-mode resume or separate attestation call. Once sealed:

- the trace hash and completeness flags are immutable;
- a second end, resume, begin, or checkpoint is rejected;
- the host/eapp cannot replace the SM-generated trace/transcript digests or
  status.

If the enclave is destroyed, times out, changes hart, or exits without
`CFA_END_AND_ATTEST`, the session can only produce `INCONCLUSIVE`.

The protected lifecycle is `IDLE -> ACTIVE -> SEALED -> CONSUMED`, where
`SEALED` exists only inside the atomic M-mode end-and-attest operation. The
claim is bound to the enclave instance generation as well as `eid` and
measurement. Successful report signing atomically consumes and zeroizes it;
sign/copy failure returns no usable report and also zeroizes it. A new begin,
timeout, destroy/recreate, `eid` reuse, or generation mismatch can never attach
a stale claim to a later enclave.

## 7. Canonical behavior and transcript commitments

The SM maintains two domain-separated SHA3-512 commitments. In this section,
all `u32`/`u64` values are little-endian; hashes, identifiers, nonces, and
measurements are fixed-length raw bytes of the size declared by the policy or
claim; and quoted domain strings mean the displayed ASCII bytes including
`\0`. Define:

```text
trace_header =
    "RESALE-CFA-TRACE\0" || u32(version)
 || enclave_measurement
 || workload_id || input_hash
 || u32(ctr_depth) || u64(ctr_control)
```

`trace_digest` is
the vendor-comparable **behavior digest**. For one exact
measured/instrumented binary, it is independent of how the same event stream
is split by drains and of asynchronous exit timing:

```text
trace_header
for every canonical event in logical execution order:
    "EVENT\0" || canonical_event

"END\0" || u64(event_count)
```

`transcript_digest` commits to how that behavior was captured, including
session identity, every segment boundary, and the final status:

```text
"RESALE-CFA-TRANSCRIPT\0" || capture_id || trace_header

for each segment in protected sequence order:
    "SEGMENT\0"
    || u64(segment_seq)
    || u64(hart_id)
    || u32(boundary_reason)
    || u32(checkpoint_id)
    || u32(entry_count)
    || canonical_event[0..entry_count-1]

"END\0"
|| u64(segment_count) || u64(event_count)
|| u32(status) || u64(loss_flags)
|| trace_digest || output_hash
```

The known v1 `loss_flags` bits are: bit 0 full-or-wrapped CTR, bit 1
configuration drift, bit 2 unsupported CTR feature/record, bit 3 abort, bit 4
timeout, bit 5 hart mismatch, bit 6 invalid validity layout, and bit 7
segment/sequence gap. All higher bits are reserved and must be zero. Any known
loss bit prevents `PASS`; an unknown nonzero bit is
`INCONCLUSIVE_UNSUPPORTED`.

`nonce`, `policy_hash`, and scheduling boundaries are intentionally not part
of `trace_digest`, so the vendor can generate the behavior reference before
the policy containing that reference is hashed. The signed claim binds
`trace_digest` and `policy_hash` as sibling fields; `transcript_digest` also
commits to `capture_id`, so substituting either is detected. `capture_id` binds
the transaction:

```text
capture_id = SHA3-256(
    "RESALE-CFA-CAPTURE\0"
 || device_id || nonce || policy_hash || workload_id
 || session_id || start_counter
)
```

Changing either digest or any claim field invalidates the Keystone signature.
The verifier recomputes both digests when raw segments are available; when
only the compact claim is returned, it relies on the allowlisted SM
measurement for correct transcript construction and still requires all
completeness fields.

## 8. Compact signed claim

The claim is designed to fit in the normal bounded Keystone attestation data
section; raw traces do not have to cross the attestation ABI.

```c
enum cfa_status {
  CFA_UNINITIALIZED = 0,        /* zeroed/partially initialized is never pass */
  CFA_INCOMPLETE = 1,
  CFA_OVERFLOW = 2,
  CFA_CONFIG_DRIFT = 3,
  CFA_UNSUPPORTED = 4,
  CFA_ABORTED = 5,
  CFA_PASS_CANDIDATE = 6,       /* set only by the successful seal path */
};

struct cfa_claim_v1 {
  uint8_t  magic[4];            /* exact bytes: 52 43 46 41 ("RCFA") */
  uint16_t version;
  uint16_t size;
  uint8_t  nonce[32];
  uint8_t  policy_hash[32];
  uint8_t  workload_id[32];
  uint8_t  input_hash[32];
  uint8_t  output_hash[32];
  uint8_t  capture_id[32];
  uint8_t  trace_digest[64];       /* behavior, drain/schedule-independent */
  uint8_t  transcript_digest[64];  /* segments, boundaries, final status */
  uint64_t session_id;
  uint64_t start_counter;
  uint64_t end_counter;
  uint64_t event_count;
  uint32_t segment_count;
  uint32_t hart_id;
  uint32_t ctr_depth;
  uint32_t status;
  uint64_t ctr_control;
  uint64_t loss_flags;
};
```

The C declaration documents fields, not a native-ABI wire format. The signed
data section is exactly 392 bytes: fields appear in the order above, arrays are
raw bytes, and every integer is fixed-width little-endian with no implicit
padding. A production encoder writes offsets explicitly; a matching in-memory
struct uses a compile-time `sizeof == 392` assertion but is never signed by
casting arbitrary struct memory. Decoders reject trailing bytes,
non-canonical enum values, and any size other than 392.

The surrounding Keystone report supplies the device public key/signatures, SM
measurement, and enclave measurement. Current Keystone does **not** thereby
establish a manufacturer certificate chain for the included public key. Before
purchase, the verifier must separately enroll a trusted manufacturer/vendor
certificate that binds `device_id` to that exact public key, or already have
the expected root public key in its trust store; the report's self-contained
key alone is not `DeviceBound`. The verifier must also check both measurements
against the policy. A valid signature from an unapproved SM is not sufficient.
It accepts `CFA_PASS_CANDIDATE` only after validating magic, version, exact
size, every enum/range, zero unknown flags, and policy count limits.

For v1, the identifier is deterministic:

```text
device_id = SHA3-256(
    "RESALE-CFA-DEVICE\0" || DER_SubjectPublicKeyInfo(attestation_public_key)
)
```

The canonical DER SPKI must be the key validated by the separately provisioned
manufacturer/vendor certificate or verifier trust-store entry; a key merely
carried inside the report cannot define a trusted identity.

## 9. Vendor policy

A `PolicyBundle` is vendor-signed and immutable by the seller/marketplace:

```json
{
  "schema": "resale-cfa-policy/v1",
  "model_id": "vendor:model:revision",
  "target_manifest_hash": "<32-byte hex>",
  "required_io_path": "sm-mediated:vendor-device-v1",
  "security_version": 1,
  "not_before": 1784764800,
  "not_after": 1816300800,
  "minimum_sm_svn": 7,
  "minimum_diagnostic_svn": 3,
  "workload_id": "<32-byte hex>",
  "diagnostic_input_hash": "<32-byte hex>",
  "approved_sm_measurements": ["<64-byte hex>"],
  "approved_enclave_measurements": ["<64-byte hex>"],
  "required_ctr": {
    "min_supported_depth": 256,
    "selected_depth": 256,
    "expected_ctr_control": "<exact 64-bit hex>",
    "require_type": true,
    "require_not_taken": true,
    "single_hart": true
  },
  "allowed_trace_digests": ["<64-byte hex>"],
  "allowed_output_digests": ["<32-byte hex>"],
  "max_events": 4096,
  "max_segments": 32,
  "vendor_key_id": "vendor-policy-2026-01",
  "signature": "<vendor signature over canonical policy>"
}
```

The encoding is not implementation-defined. Let `policy_body` be the complete
JSON object above with the top-level `signature` member omitted, serialized
with RFC 8785 JSON Canonicalization Scheme (JCS). Then:

```text
policy_hash = SHA3-256("RESALE-CFA-POLICY\0" || JCS(policy_body))
signature   = Sign_vendor(
                "RESALE-CFA-POLICY-SIGNATURE\0" || policy_hash
              )
```

The allowlists, key ID, security version, workload, measurements, limits, and
CTR configuration are therefore all signed. The signature bytes themselves
are excluded, eliminating self-reference. `trace_digest` likewise excludes
`policy_hash`; otherwise a policy containing its own allowed trace digest
would be impossible to construct without solving a hash fixed point.

`expected_ctr_control` is compared with the complete standard/custom control
word after WARL write/read-back, not only with a set-bit mask. For the MVP it
encodes U recording on; M/S, MTE/STE, RASEMU, custom-extension, and unwanted
inhibit bits off; and NTBREN plus the selected TYPE behavior exactly as the
policy requires. Unsupported optional bits or any read-back difference are
`INCONCLUSIVE`, preventing an unmentioned mode from being enabled.

Exact purchase-time hash binding is not itself a revocation mechanism. On
enrollment and every remeasurement, the verifier also requires that the policy
is within its validity interval, absent from the vendor's authenticated
revocation feed, and that quoted SM/diagnostic security versions meet the
signed minima. The MVP does not silently migrate policies: an expired or
revoked enrolled policy yields no `PASS`. Supporting an update requires a
separately specified vendor-signed migration that names the old and new policy
hashes and proves that the new baseline is not weaker.

For the MVP, nondeterminism is represented by an explicit finite set of
allowed trace/output digests. A general CFG alone is not an adequate behavior
policy: it admits many vendor-unintended but CFG-legal paths. A later version
may carry a trace automaton and authenticated raw-trace chunks, but it must
preserve the same completeness rules.

No violation tolerance is permitted. A known extraction gap is
`INCONCLUSIVE`, not "up to ten violations is normal."

## 10. Three-valued verifier

The verifier returns:

- `PASS`: all cryptographic, identity, freshness, measurement, completeness,
  CTR capability, trace, and output checks pass;
- `FAIL`: a concrete contradiction exists, such as a bad signature, wrong
  device/policy/nonce/measurement, or a complete trace/output outside the
  allowlist;
- `INCONCLUSIVE`: evidence is missing or its completeness cannot be proved,
  including overflow, timeout, unsupported CTR fields, sequence gaps, abort,
  or configuration drift.

The marketplace and buyer accept only `PASS`. They may operationally treat
`FAIL` and `INCONCLUSIVE` alike ("do not accept the device"), but research
results must not call every inconclusive run a detected attack.

Recommended decision order:

```text
malformed or unsupported                         -> INCONCLUSIVE
missing expected policy/challenge/device context -> INCONCLUSIVE
unsolicited, expired, or consumed nonce           -> FAIL
signature chain invalid                          -> FAIL
device, nonce, policy, workload mismatch         -> FAIL
SM/enclave measurement not allowlisted           -> FAIL
claim status/loss/sequence not complete           -> INCONCLUSIVE
CTR capability below policy                       -> INCONCLUSIVE
trace or output digest outside policy             -> FAIL
otherwise                                         -> PASS
```

## 11. Resale and post-purchase protocol

### 11.1 Vendor/listing evidence

1. The marketplace identifies a listing and verifies that the vendor policy is
   current and unrevoked.
2. The vendor/verifier sends a fresh nonce to the physical device.
3. The device executes one v2 CTR transaction before the verifier's challenge
   deadline.
4. The vendor verifies the full predicate and, only on `PASS`, creates a
   versioned JCS certificate body:

```json
{
  "schema": "resale-cfa-handover/v1",
  "device_id": "<32-byte hex>",
  "model_id": "vendor:model:revision",
  "listing_id": "<marketplace identifier>",
  "buyer_id": "<identifier or null>",
  "policy_hash": "<32-byte hex>",
  "evidence_hash": "<32-byte hex>",
  "issue_time": 1784764800,
  "expiry": 1784851200,
  "random_serial": "<32-byte hex>"
}
```

```text
evidence_hash = SHA3-256(
    "RESALE-CFA-EVIDENCE\0" || u32le(report_wire_size) || report_wire_bytes
)
handover_hash = SHA3-256(
    "RESALE-CFA-HANDOVER\0" || JCS(handover_body)
)
signature = Sign_vendor(
    "RESALE-CFA-HANDOVER-SIGNATURE\0" || handover_hash
)
```

The serialized report length, versioned domains, and JCS field boundaries
prevent ambiguous variable-length concatenations. The certificate consists of
`handover_body`, the vendor key ID, and `signature`.

The certificate is evidence that the vendor accepted one inspection. It is
not a substitute for inspecting the device that is actually handed over.

### 11.2 Buyer handover check

At physical receipt the buyer:

1. verifies the vendor policy is current/unrevoked and verifies the handover
   certificate;
2. checks that the live attestation chain has the certificate's `device_id`;
3. generates a new nonce locally;
4. runs the same `policy_hash` and `workload_id` on the received device;
5. accepts only a fresh `PASS`.

This closes report replay and clean-donor substitution at handover, assuming a
non-extractable unique device key.

### 11.3 Post-purchase remeasurement

The buyer repeats the same procedure with another fresh nonce. The new
evidence is compared to the **same current, unrevoked policy**, not merely
byte-compared with the seller's report.

Two successful point-in-time checks do not prove continuity between them. If
continuity is required, add:

- a hardware monotonic boot/capture counter;
- an SM-maintained hash chain;
- explicit power-loss/gap records;
- periodic anchoring to a buyer/vendor ledger.

Without all four, a modification that is installed and later fully restored
remains out of scope.

## 12. Detection boundary

| Scenario | Result when requirements hold |
|---|---|
| old report replay | `FAIL` due to nonce mismatch |
| clean donor report | `FAIL` due to device ID mismatch |
| policy differs from enrolled hash | `FAIL` due to exact policy binding |
| enrolled policy or allowed image later revoked | no `PASS` by online validity/SVN check |
| modified SM or diagnostic image | `FAIL` due to measurement allowlist |
| ROP/JOP causing a different complete trace | `FAIL` due to trace digest |
| diagnostic result differs with same trace | `FAIL` due to output digest |
| CTR disabled/reconfigured | `INCONCLUSIVE` due to config drift |
| capacity exceeded or a segment is missing | `INCONCLUSIVE` |
| seller prevents the check | no `PASS` (availability is out of scope) |
| dormant change not exercised | not detected |
| data-only change with approved output/trace | not detected |
| tamper then restore between checks | not detected without continuous log |
| malicious CTR/CPU/ROM/device key | out of scope |

## 13. Keystone implementation map

Implement v2 separately from `ctr_snapshot.c`; do not extend the per-`satp`
watch ring.

“Separately” does not mean that both collectors may touch the same hardware.
The current `swap_prev_smode_csrs()`/legacy snapshot path clears or rewrites
CTR state during context switches and could erase a v2 segment before it is
drained. Legacy monitoring and v2 must be build-time or runtime mutually
exclusive. Every write to CTR control, depth, status, WRPTR, entry state, and
SCTRCLR must go through one `cfa_session` ownership layer while a v2 session is
active; any unexpected writer/configuration change seals the run as
`INCONCLUSIVE_CONFIG_DRIFT`.
The legacy helper that treats indirect-CSR indices as physical slots and
reorders them with WRPTR is not reusable: architectural indices are already
the logical youngest-first view.

### Security Monitor

New:

- `sm/src/cfa_session.c`
- `sm/src/cfa_session.h`

Changes:

- `sm/src/enclave.h`: one protected session per enclave, or a bounded SM
  table keyed by `eid`;
- `sm/src/enclave.c`: drain before enclave-to-host transition, arm after
  same-hart resume, and inject the sealed claim into attestation;
- `sm/src/sm-sbi*.c`: enclave-only begin/checkpoint/end-and-attest FIDs;
- `sm/src/thread.c`: global default is CTR disabled and inaccessible below
  M-mode; remove/bypass the legacy unconditional clear while v2 owns CTR, and
  enable it only for an active enclave segment;
- `sm/src/objects.mk`: add the new collector.

No host FID may register, freeze, choose a PID, choose a `satp`, or fetch a
raw prior frame.

### Runtime and SDK

- add fixed-size syscall wrappers for begin/checkpoint/end-and-attest;
- verify every pointer lies in EPM before the SM copies it;
- add a checkpoint macro that cannot be optimized away;
- add a build-time analyzer proving the maximum qualified transfers between
  checkpoints is below the selected depth.

### Diagnostic and verifier

- add a small static `examples/resale-cfa` diagnostic;
- generate a vendor policy from the exact SM/eapp build and prescribed input;
- add a verifier that requires device key, nonce, policy, SM allowlist, and
  enclave allowlist; none may default to "unchecked";
- keep verdicts three-valued and use exit codes `0=PASS`, `1=FAIL`,
  `2=INCONCLUSIVE`.

## 14. Test requirements

### Unit/model tests

- valid purchase check and valid same-policy remeasurement;
- stale nonce replay;
- device substitution;
- policy/workload substitution;
- unapproved SM/enclave measurement;
- illegal trace and wrong output;
- full-ring/overflow ambiguity;
- missing segment or sequence discontinuity;
- configuration drift and unsupported TYPE/NTBREN;
- async exit/resume preserving event order;
- wrong-hart resume;
- end without begin, duplicate begin/end, destroy before end;
- fail-closed parsing of truncation, extra fields, and integer overflow.

### QEMU integration tests

- chronological entry order against a hand-written branch sequence;
- boundary cases with 0, 1, `depth-1`, `depth`, and `depth+1` transfers;
- interrupt at every instruction window around checkpoint/exit;
- untrusted host executing branches between exit and resume does not enter the
  digest;
- host attempts all CFA FIDs and receives `SBI_ERR_DENIED`;
- report replay with a new nonce fails;
- two fresh executions of the same binary/event stream with different
  asynchronous-exit drain splits produce the same trace digest but different
  valid transcript digests;
- a controlled return-target change produces a different trace digest;
- all incomplete paths produce `INCONCLUSIVE`, never `PASS`.

### Hardware acceptance

QEMU demonstrates software wiring, not physical trust. A real target must also
demonstrate:

- per-device key provisioning and certificate enrollment;
- immutable/verified first-stage boot;
- CTR capability and behavior matching Smctr/Ssctr 1.0;
- PMP/Smstateen isolation and IOPMP/IOMMU enforcement (or demonstrated trusted
  quiescence of every DMA-capable bus master);
- power-cycle and counter behavior;
- single-hart pinning or a reviewed per-hart implementation.

## 15. Security statement for a paper

> Resale-CFA v2 performs fresh, device-bound control-flow attestation of a
> vendor-measured diagnostic enclave under an exact vendor-signed policy. The
> Security Monitor starts capture only after receiving the verifier challenge,
> exclusively owns CTR, drains every bounded segment without accepting a full
> ring, and signs the trace commitment together with completeness metadata.
> Purchase-time and post-purchase evidence are accepted only when both satisfy
> the same policy. The scheme detects modifications only insofar as they alter
> an allowlisted measurement, the prescribed workload's complete control-flow
> record, or its approved output at inspection time. It does not prove past
> usage, continuous absence of tampering between inspections, dormant
> modifications, or data-only attacks that preserve the approved observation.

## 16. Normative references

- [RISC-V Smctr/Ssctr 1.0](https://docs.riscv.org/reference/isa/v20260120/priv/smctr.html)
- [Keystone Security Monitor](https://docs.keystone-enclave.org/en/latest/Security-Monitor/)
- [Keystone attestation](https://docs.keystone-enclave.org/en/latest/Keystone-Applications/Attestation.html)
- [RFC 8785: JSON Canonicalization Scheme](https://www.rfc-editor.org/rfc/rfc8785)
- local audit: [`cfa-security-audit.md`](./cfa-security-audit.md)
