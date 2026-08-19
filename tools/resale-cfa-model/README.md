# Resale CFA protocol/state-machine model

This directory is an executable reference model for a deliberately narrow
resale-device CFA design. It measures the execution of a known diagnostic
enclave inside an SM-owned CTR transaction:

```text
verifier fresh challenge
  -> SM begin (device, policy, nonce, enclave/workload/input, CTR depth)
  -> hardware-observed records
  -> zero or more SM drains (ordered segments + hash chain)
  -> SM end (output, complete/saturation + hardware-rooted attestation)
  -> verifier PASS / FAIL / INCONCLUSIVE
```

There is no Linux process watcher and no `satp`-based attribution. The model
binds a purchase result to the device, policy digest, diagnostic-enclave
measurement, workload ID, input hash, expected output hash, capture depth, and
purchase evidence. A later challenge is derived from an enrollment recorded by
the verifier, so a caller cannot invent an enrollment or silently substitute a
different device, workload, or policy.

The enrollment table represents one durable marketplace/verifier service.
Cross-verifier transfer, vendor-signed handover certificates, policy
revocation, and enrollment persistence are specified in
[`../../docs/resale-cfa-v2.md`](../../docs/resale-cfa-v2.md), but are not
implemented by this in-memory core model.

Verdicts have intentionally different meanings:

- `PASS`: this complete, fresh diagnostic execution followed the enrolled
  policy.
- `FAIL`: positive integrity failure, including authentication/binding
  failure, illegal control flow, an unapproved complete trace, or unexpected
  diagnostic output.
- `INCONCLUSIVE`: authenticated evidence is incomplete, or the caller asks
  whether the device was *never* temporarily modified between point-in-time
  measurements. CTR saturation is also `INCONCLUSIVE`, never `PASS`: with a
  modulo write pointer, exactly full and already wrapped are indistinguishable.
  Missing, reordered, or chain/sequence-inconsistent segments are likewise
  incomplete evidence rather than positive evidence of an attack.

The vendor policy contains complete ordered trace sequences, not merely a set
of CFG-legal edges. This prevents an unintended splice of individually legal
edges from passing. The hardware-ring model has `N` valid bits and a modulo
write pointer: writes can wrap and overwrite old records, architectural logical
entry 0 is the youngest, and drain reverses that view into chronological
order. Only drains containing at most `N-1` records are complete; all `N`
slots valid is sticky saturation and can never produce `PASS`.

Run the model and tests with only Python's standard library:

```sh
cd keystone/tools/resale-cfa-model
python3 demo.py
python3 -m unittest -v test_model.py
```

## Security boundary and limitation

This is **not CTR hardware, Keystone SM firmware, or production
cryptography**. It is a protocol/state-machine model. `observe()` represents
records written by protected hardware, and HMAC represents a hardware-rooted
attestation signature—not a production shared-key design. The trusted SM
measurement, device certificate chain, non-exportable device key, and vendor
signature over the policy are abstracted by the configured trust store and
policy object. A hardware implementation must enforce exclusive transaction
ownership, atomic CTR reset/drain, protected sequence and saturation state, key
isolation, and verifier-quality device certificates.

`Edge` values are abstract CFG locations, and the small test depths are not
architectural RISC-V depth encodings. The model intentionally omits the
design's separate behavior/transcript digests, empty asynchronous boundaries,
hart/configuration/TYPE registers, real Keystone report wire parser, SM
measurement verification, and vendor policy signature/revocation protocol.
Those remain implementation requirements in the design document; passing this
model does not validate them.

The measured diagnostic supplies the workload/input binding at `begin` and the
output hash at `end`; omitting an output is `INCONCLUSIVE`, while a wrong output
is `FAIL`. A production protocol must additionally give pending challenges a
short, persisted expiry/deadline. This in-memory model enforces one-time nonces
but does not model wall-clock expiry.

Point-in-time CFA cannot detect an attack that is removed or disabled before
both diagnostic windows. The model therefore returns `INCONCLUSIVE` for the
strong claim “never tampered since purchase,” even when both observed runs
individually pass. Its positive detection scope is limited to modifications
that change the complete, captured diagnostic control-flow trace; data-only
changes and target state outside the diagnostic's coverage are not detected.
The full design therefore requires one authenticated, SM-mediated target
adapter before claiming detection of a real resale-device component.
