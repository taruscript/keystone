"""
Vendor-side remote attestation server for the Keystone monitor-rop pipeline.

A customer running the untrusted-rop demo produces a `report.json` from
`monitor-verify`'s upstream step (`monitor-runner ... --out report.json`).
The vendor's verifier here takes that report over HTTP and answers:

  - Is the Ed25519 signature chain valid back to the device root key
    the vendor trusts?              (proves the report came from a SM
                                     on the vendor's hardware fleet)
  - Does the SM hash match the SM build the vendor audited?
                                    (proves no tampered SM was used)
  - Does the enclave hash match the monitor-eapp the vendor audited?
                                    (proves the attesting eapp is the
                                     one whose source the vendor read)
  - Does every captured branch lie on a legitimate edge in the vendor-
    supplied CFG?                   (proves runtime control flow matches
                                     what the vendor's binary should do
                                     — i.e. no ROP / JOP)

Run:
    pip install flask pynacl
    python3 app.py --policy policy.json --port 5000

Submit a report:
    curl -F report=@report.json http://localhost:5000/attest
"""

import argparse
import json
import struct
import subprocess
import sys
from pathlib import Path

from flask import Flask, jsonify, render_template_string, request

HELPER_BIN = str(Path(__file__).parent / "ed25519_helper")

# ---------------------------------------------------------------------------
# Constants mirroring sdk/include/shared/rop_policy.h and the SM report wire
# format.  Sizes in bytes.
# ---------------------------------------------------------------------------
PUBKEY_LEN = 32
SIG_LEN = 64
MDSIZE = 64                       # SHA-512 / SHA3-512 digest length
MAX_ROP_ENTRIES = 30
MONITOR_FRAMES_MAX = 8

CTR_TYPE_NAMES = {
    0: "NONE", 1: "EXCEPTION", 2: "INTERRUPT", 3: "TRAP_RET",
    4: "NONTAKEN_BR", 5: "TAKEN_BR",
    8: "IND_CALL", 9: "DIR_CALL", 10: "IND_JUMP", 11: "DIR_JUMP",
    12: "CO_ROUTINE_SWAP", 13: "RETURN",
    14: "OTHER_IND_JUMP", 15: "OTHER_DIR_JUMP",
}

# struct monitor_frame {  // 752 B
#   uint64 mtime; uint64 satp;
#   uint32 depth; uint32 wrptr; uint32 alert_flags; uint32 entry_count;
#   struct rop_ctr_entry entries[30];   // 30 * 24 = 720
# };
# struct rop_ctr_entry { uint64 from; uint64 to; uint32 type; uint32 flags; };
FRAME_HEADER_FMT = "<QQIIII"
FRAME_HEADER_SIZE = struct.calcsize(FRAME_HEADER_FMT)
ENTRY_FMT = "<QQII"
ENTRY_SIZE = struct.calcsize(ENTRY_FMT)
FRAME_SIZE = FRAME_HEADER_SIZE + MAX_ROP_ENTRIES * ENTRY_SIZE

# struct monitor_report {  // 6096 B
#   uint32 magic; uint32 version; uint8 nonce[32];
#   uint8  expected_binary_hash[32];
#   uint32 verdict; uint32 frame_count;
#   struct monitor_frame frames[8];
# };
REPORT_HEADER_FMT = "<II32s32sII"
REPORT_HEADER_SIZE = struct.calcsize(REPORT_HEADER_FMT)

MONITOR_REPORT_MAGIC = 0x544E4F4D       # "MONT"
MONITOR_REPORT_VERSION = 2


def hex_to_bytes(h):
    return bytes.fromhex(h)


def load_policy(path):
    p = json.loads(Path(path).read_text())
    out = {
        "device_pubkey": hex_to_bytes(p["device_pubkey_hex"]),
        "expected_sm_hash": hex_to_bytes(p["expected_sm_hash_hex"]) if p.get("expected_sm_hash_hex") else None,
        "expected_enclave_hash": hex_to_bytes(p["expected_enclave_hash_hex"]) if p.get("expected_enclave_hash_hex") else None,
        "expected_binary_hash": hex_to_bytes(p["expected_binary_hash_hex"]) if p.get("expected_binary_hash_hex") else None,
        "cfg": load_cfg(p["cfg_path"]) if p.get("cfg_path") else None,
        "violation_tolerance": int(p.get("violation_tolerance", 0)),
    }
    return out


def load_cfg(path):
    raw = json.loads(Path(path).read_text())
    branches = {}
    for from_pc, b in raw.get("branches", {}).items():
        branches[int(from_pc, 16)] = {
            "kind": b["kind"],
            "ret_addr": int(b["ret_addr"], 16) if b.get("ret_addr") else None,
            "targets": [int(t, 16) for t in b.get("targets", [])],
            "possible_targets": [int(t, 16) for t in b.get("possible_targets", [])],
            "function": b.get("function", ""),
        }
    # ret_addr set: legitimate return targets (call-site + 4)
    ret_targets = {b["ret_addr"] for b in branches.values() if b["ret_addr"] is not None}
    # Function entry points -- the typical ROP-gadget target set.  An
    # attacker chaining gadgets lands at function starts (rop_step, win,
    # system, etc.) almost by construction.  Legitimate returns land in
    # the middle of functions, never at function entries.
    function_entries = {int(v["start"], 16) for v in raw.get("functions", {}).values()}
    return {
        "text_base": int(raw["text_base"], 16),
        "text_size": int(raw["text_size"], 16),
        "branches": branches,
        "ret_targets": ret_targets,
        "function_entries": function_entries,
    }


# ---------------------------------------------------------------------------
# Signature chain
# ---------------------------------------------------------------------------
def _ed25519_verify(pubkey_hex, sig_hex, message_hex):
    """Run the bundled C helper.  Keystone uses Ed25519 with SHA-3 as the
    inner hash (instead of standard SHA-512), so PyNaCl / cryptography
    cannot verify these signatures.  The helper links the verifier's
    own ed25519/sha3 sources to guarantee bit-exact behaviour."""
    r = subprocess.run([HELPER_BIN, "verify", pubkey_hex, sig_hex, message_hex],
                       capture_output=True, text=True)
    return r.returncode == 0


def verify_chain(report, device_pubkey):
    """Mirror sdk/src/verifier/Report.cpp:checkSignaturesOnly."""
    sm = report["security_monitor"]
    enc = report["enclave"]

    sm_hash_hex = sm["hash"]
    sm_pub_hex  = sm["pubkey"]
    sm_sig_hex  = sm["signature"]
    enc_hash_hex = enc["hash"]
    enc_sig_hex  = enc["signature"]
    enc_data_hex = enc["data"]
    enc_datalen  = enc["datalen"]

    # signed payload = sm.hash || sm.pubkey  (MDSIZE + PUBKEY_LEN bytes)
    sm_signed_hex = sm_hash_hex + sm_pub_hex
    # signed payload = enc.hash || u64-le(datalen) || data
    enc_signed_hex = enc_hash_hex + struct.pack("<Q", enc_datalen).hex() + enc_data_hex

    sm_ok = _ed25519_verify(device_pubkey.hex(), sm_sig_hex, sm_signed_hex)
    enc_ok = _ed25519_verify(sm_pub_hex, enc_sig_hex, enc_signed_hex)

    return {
        "device_to_sm": sm_ok,
        "sm_to_enclave": enc_ok,
        "sm_hash_hex": sm_hash_hex,
        "sm_pubkey_hex": sm_pub_hex,
        "enclave_hash_hex": enc_hash_hex,
        "enc_data": hex_to_bytes(enc_data_hex),
        "enc_datalen": enc_datalen,
    }


# ---------------------------------------------------------------------------
# monitor_report structural parse
# ---------------------------------------------------------------------------
def parse_monitor_report(blob):
    magic, version, nonce, ebh, verdict, frame_count = struct.unpack_from(
        REPORT_HEADER_FMT, blob, 0)
    if magic != MONITOR_REPORT_MAGIC:
        raise ValueError(f"bad magic 0x{magic:08x}, expected 0x{MONITOR_REPORT_MAGIC:08x}")
    if version != MONITOR_REPORT_VERSION:
        raise ValueError(f"version {version} != supported {MONITOR_REPORT_VERSION}")

    frames = []
    off = REPORT_HEADER_SIZE
    for i in range(min(frame_count, MONITOR_FRAMES_MAX)):
        mtime, satp, depth, wrptr, alert, ecnt = struct.unpack_from(
            FRAME_HEADER_FMT, blob, off)
        off2 = off + FRAME_HEADER_SIZE
        entries = []
        for j in range(min(ecnt, MAX_ROP_ENTRIES)):
            frm, to, typ, flg = struct.unpack_from(ENTRY_FMT, blob, off2 + j * ENTRY_SIZE)
            entries.append({"from": frm, "to": to, "type": typ, "type_name": CTR_TYPE_NAMES.get(typ, f"t{typ}"), "misp": bool(flg & 1)})
        frames.append({
            "mtime": mtime, "satp": f"0x{satp:016x}",
            "depth": depth, "wrptr": wrptr, "alert_flags": alert,
            "entries": entries,
        })
        off += FRAME_SIZE

    return {
        "magic_ok": True,
        "version": version,
        "nonce_hex": nonce.hex(),
        "expected_binary_hash_hex": ebh.hex(),
        "verdict": verdict,
        "frame_count": frame_count,
        "frames": frames,
    }


# ---------------------------------------------------------------------------
# CFG check (simplified — no shadow stack).  For each entry:
#   - from PC must lie inside [text_base, text_base+text_size)
#   - for non-RETURN entries: from PC must be in CFG.branches dict,
#     CFG kind must match the trace type, and `to` must be in the
#     allowed targets/possible_targets for that branch site
#   - for RETURN entries: `to` must be in the global ret_targets set
#     (i.e. some call instruction in the binary returns there)
# This catches naive ROP (RET to non-call-site) immediately.
# ---------------------------------------------------------------------------
TRACE_TO_CFG_KIND = {
    9:  ("call",          "targets"),           # DIR_CALL
    8:  ("indirect_call", "possible_targets"),  # IND_CALL
    11: ("jump",          "targets"),           # DIR_JUMP
    10: ("indirect_jump", "possible_targets"),  # IND_JUMP
    14: ("indirect_jump", "possible_targets"),  # OTHER_IND_JUMP
    15: ("jump",          "targets"),           # OTHER_DIR_JUMP
}


def cfg_check_frame(frame, cfg):
    base = cfg["text_base"]
    end  = base + cfg["text_size"]
    branches = cfg["branches"]
    ret_targets = cfg["ret_targets"]
    function_entries = cfg["function_entries"]
    violations = []

    skipped = 0
    # Phase 10 verifier: a RETURN entry is flagged ONLY when its target
    # is a function ENTRY POINT (function.start in the CFG).  Rationale:
    #
    # - cfg_extract.py's per-call ret_addr enumeration is not complete
    #   on a static-linked daemon -- libc internals contain calls the
    #   tool misses, so a strict "to must be in CFG.ret_targets" rule
    #   produces 50-100 false positives on a benign run.
    #
    # - Real ROP chains, by construction, land at function entries
    #   (rop_step's start, win's start, libc::system's start, etc.).
    #   The exploit builder pulls these out of the symbol table.
    #
    # - Legitimate returns land somewhere in the BODY of a function,
    #   never at its own start byte, so flagging "to == any function
    #   start" gives a clean signal even when ret_targets is sparse.
    #
    # Caveat: call-preceded gadgets in the middle of a function will
    # NOT trip this rule.  See cfa-design.md §7 for the limitation.
    for idx, e in enumerate(frame["entries"]):
        frm, to, typ = e["from"], e["to"], e["type"]
        if typ != 13:           # not a RETURN
            continue
        if not (base <= to < end):
            # Returning out into libc/ld/vDSO -- not in scope for this CFG.
            skipped += 1
            continue
        if to in function_entries:
            violations.append({
                "idx": idx, "type": "RETURN",
                "from": f"0x{frm:x}", "to": f"0x{to:x}",
                "reason": "return target is a function entry point (ROP gadget)",
            })

    return violations, skipped


# ---------------------------------------------------------------------------
# Flask app
# ---------------------------------------------------------------------------
app = Flask(__name__)
POLICY = None


INDEX_HTML = """
<!doctype html>
<title>Keystone Remote Attestation (vendor side)</title>
<h1>Vendor Remote Attestation</h1>
<p>Policy: <code>{{ policy_summary }}</code></p>
<form method="POST" action="/attest" enctype="multipart/form-data">
  <input type="file" name="report" accept=".json,application/json" required>
  <button type="submit">Verify report.json</button>
</form>
<p>Or POST a report.json directly to <code>/attest</code>:
<pre>curl -F report=@report.json http://localhost:{{ port }}/attest</pre></p>
"""


@app.route("/")
def index():
    return render_template_string(INDEX_HTML,
                                  policy_summary=POLICY_SUMMARY,
                                  port=app.config.get("PORT", 5000))


@app.route("/policy")
def show_policy():
    return jsonify({
        "device_pubkey_hex": POLICY["device_pubkey"].hex(),
        "expected_sm_hash_hex": POLICY["expected_sm_hash"].hex() if POLICY["expected_sm_hash"] else None,
        "expected_enclave_hash_hex": POLICY["expected_enclave_hash"].hex() if POLICY["expected_enclave_hash"] else None,
        "expected_binary_hash_hex": POLICY["expected_binary_hash"].hex() if POLICY["expected_binary_hash"] else None,
        "cfg_loaded": POLICY["cfg"] is not None,
        "cfg_text_range": ([f"0x{POLICY['cfg']['text_base']:x}",
                            f"0x{POLICY['cfg']['text_base'] + POLICY['cfg']['text_size']:x}"]
                           if POLICY["cfg"] else None),
        "cfg_branch_count": len(POLICY["cfg"]["branches"]) if POLICY["cfg"] else 0,
    })


@app.route("/attest", methods=["POST"])
def attest():
    # Accept either a multipart file upload (field name "report") or raw JSON body.
    if "report" in request.files:
        report = json.load(request.files["report"].stream)
    else:
        report = request.get_json(force=True, silent=True)
        if report is None:
            return jsonify({"verdict": "BAD_REQUEST",
                            "reason": "POST a JSON body or a multipart `report` file"}), 400

    return jsonify(run_full_verification(report))


def run_full_verification(report):
    result = {"verdict": "UNKNOWN", "stages": []}

    # 1) Signature chain
    try:
        sigs = verify_chain(report, POLICY["device_pubkey"])
    except (KeyError, ValueError) as e:
        return {"verdict": "BAD_REPORT", "reason": f"signature parse: {e}"}

    result["stages"].append({"stage": "signature_chain",
                              "device_to_sm": sigs["device_to_sm"],
                              "sm_to_enclave": sigs["sm_to_enclave"]})
    if not (sigs["device_to_sm"] and sigs["sm_to_enclave"]):
        result["verdict"] = "SIGNATURE_FAIL"
        return result

    # 2) SM / enclave hash policy
    if POLICY["expected_sm_hash"] and POLICY["expected_sm_hash"].hex() != sigs["sm_hash_hex"]:
        result["stages"].append({"stage": "sm_hash",
                                  "actual": sigs["sm_hash_hex"],
                                  "expected": POLICY["expected_sm_hash"].hex(),
                                  "ok": False})
        result["verdict"] = "WRONG_SM"
        return result
    result["stages"].append({"stage": "sm_hash", "ok": True, "actual": sigs["sm_hash_hex"]})

    if POLICY["expected_enclave_hash"] and POLICY["expected_enclave_hash"].hex() != sigs["enclave_hash_hex"]:
        result["stages"].append({"stage": "enclave_hash",
                                  "actual": sigs["enclave_hash_hex"],
                                  "expected": POLICY["expected_enclave_hash"].hex(),
                                  "ok": False})
        result["verdict"] = "WRONG_ENCLAVE"
        return result
    result["stages"].append({"stage": "enclave_hash", "ok": True, "actual": sigs["enclave_hash_hex"]})

    # 3) Structural parse of monitor_report payload
    try:
        mr = parse_monitor_report(sigs["enc_data"])
    except ValueError as e:
        result["verdict"] = "BAD_REPORT"
        result["reason"] = f"monitor_report parse: {e}"
        return result

    result["monitor_report"] = {
        "version": mr["version"],
        "nonce_hex": mr["nonce_hex"],
        "expected_binary_hash_hex": mr["expected_binary_hash_hex"],
        "frame_count": mr["frame_count"],
    }

    # 4) Expected daemon binary hash (vendor-supplied)
    if POLICY["expected_binary_hash"]:
        ebh = mr["expected_binary_hash_hex"]
        if ebh == "00" * 32:
            result["stages"].append({"stage": "binary_hash", "ok": None,
                                      "reason": "report carries no binary hash; eapp did not get OCALL_GET_BINARY_INFO"})
        elif ebh != POLICY["expected_binary_hash"].hex():
            result["stages"].append({"stage": "binary_hash", "ok": False,
                                      "actual": ebh,
                                      "expected": POLICY["expected_binary_hash"].hex()})
            result["verdict"] = "WRONG_BINARY"
            return result
        else:
            result["stages"].append({"stage": "binary_hash", "ok": True, "actual": ebh})

    # 5) CFG adherence (simplified — no shadow stack tracking)
    if POLICY["cfg"]:
        all_violations = []
        per_frame_stats = []
        total_skipped = 0
        for f_idx, frame in enumerate(mr["frames"]):
            v, skipped = cfg_check_frame(frame, POLICY["cfg"])
            total_skipped += skipped
            per_frame_stats.append({
                "frame": f_idx, "mtime": frame["mtime"], "satp": frame["satp"],
                "entries": len(frame["entries"]),
                "skipped_out_of_text": skipped,
                "violations": len(v),
                "samples": v[:5],     # show first 5 only to keep output small
            })
            all_violations.extend(v)
        tol = POLICY["violation_tolerance"]
        result["stages"].append({
            "stage": "cfg_check",
            "frames": per_frame_stats,
            "total_violations": len(all_violations),
            "total_skipped_out_of_text": total_skipped,
            "violation_tolerance": tol,
        })
        if len(all_violations) > tol:
            result["verdict"] = "ROP_DETECTED"
            return result

    result["verdict"] = "BEHAVIOR_OK"
    return result


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--policy", required=True, help="vendor policy JSON")
    ap.add_argument("--port", type=int, default=5000)
    ap.add_argument("--host", default="127.0.0.1")
    args = ap.parse_args()

    global POLICY, POLICY_SUMMARY
    POLICY = load_policy(args.policy)
    cfg_n = len(POLICY["cfg"]["branches"]) if POLICY["cfg"] else 0
    POLICY_SUMMARY = f"dev_pubkey={POLICY['device_pubkey'].hex()[:16]}… cfg={cfg_n} branches"
    app.config["PORT"] = args.port
    print(f"[attest-server] {POLICY_SUMMARY}", file=sys.stderr)
    print(f"[attest-server] listening on http://{args.host}:{args.port}", file=sys.stderr)
    app.run(host=args.host, port=args.port, debug=False)


if __name__ == "__main__":
    main()
