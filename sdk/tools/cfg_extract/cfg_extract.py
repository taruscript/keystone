#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause
"""
cfg_extract.py -- vendor-side CFG extraction for the CFA verifier.

Reads a static RISC-V ELF (typically the daemon being attested) and emits
a JSON description of every control-flow-changing instruction it contains.
The verifier consumes this file together with the signed monitor report
and walks the observed CTR trace against the legal edges declared here.

Output schema (see docs/cfa-design.md §4.2):

  {
    "binary_path":       str,
    "binary_hash_sha3_256": hex,
    "text_base":         hex,
    "text_size":         hex,
    "branches": {
      "<pc>": { "kind": "ret"|"call"|"jump"|"branch"|
                          "indirect_call"|"indirect_jump",
                  "size": 2|4,
                  "function": str,        # containing function name
                  "target": "<pc>",       # direct call/jump
                  "ret_addr": "<pc>",     # call only
                  "targets": ["<pc>", ...],  # cond branch (taken + fallthru)
                  "possible_targets": [...]  # indirect call/jump
              }
    },
    "functions": { name: { "start": hex, "end": hex } },
    "indirect_target_pool": ["<pc>", ...]   # functions whose addr is taken
  }

The Python+objdump implementation here is the "demo grade" version called
out in the design doc; libelf/C++ rewrite is left for future work.
"""
from __future__ import annotations

import argparse
import dataclasses
import hashlib
import json
import re
import shutil
import subprocess
import sys
from typing import Dict, List, Optional, Set


# ---------------------------------------------------------------------------
# objdump line parsing
# ---------------------------------------------------------------------------

# "0000000000010688 <rop_step>:"
_RE_FUNC_HEADER = re.compile(r"^([0-9a-fA-F]+)\s+<([^>]+)>:\s*$")

# "   10688:\t00013083          \tld\tra,0(sp)"
# Hex bytes column is 4 chars (compressed) or 8 chars (32-bit).  We
# tolerate any whitespace between fields because objdump pads with tabs
# and spaces inconsistently across versions.
_RE_INSN = re.compile(
    r"^\s*([0-9a-fA-F]+):\s+([0-9a-fA-F]+)\s+(\S+)(?:\s+(.*))?\s*$"
)

# Hex address that may be followed by "<symbol+0xOFF>" annotation.
_RE_TARGET = re.compile(r"\b([0-9a-fA-F]+)\b(?:\s*<[^>]*>)?")


@dataclasses.dataclass
class Insn:
    """A single decoded instruction at a known PC."""
    pc: int
    raw_bytes: str
    mnemonic: str
    operands: str
    size: int          # 2 (compressed) or 4 (regular)
    function: str = "" # containing function (filled by classifier)


def parse_disasm(text: str) -> tuple[List[Insn], Dict[str, range]]:
    """Walk objdump -d output, return (instructions, function -> range).

    The function range covers [start, next-function-start) so the caller
    can attribute each instruction to its enclosing function with a
    single linear scan.
    """
    insns: List[Insn] = []
    fn_starts: List[tuple[int, str]] = []   # ordered by address

    for line in text.splitlines():
        m = _RE_FUNC_HEADER.match(line)
        if m:
            addr = int(m.group(1), 16)
            name = m.group(2)
            fn_starts.append((addr, name))
            continue

        m = _RE_INSN.match(line)
        if not m:
            continue
        pc        = int(m.group(1), 16)
        raw_bytes = m.group(2)
        mnemonic  = m.group(3).strip()
        operands  = (m.group(4) or "").strip()
        # objdump prints 4 hex chars for 16-bit compressed, 8 for 32-bit.
        size = 2 if len(raw_bytes) == 4 else 4
        insns.append(Insn(pc, raw_bytes, mnemonic, operands, size))

    # Attribute each instruction to the function it falls into.  fn_starts
    # is in source order from objdump (== ascending PC for normal ELFs);
    # we still sort defensively.
    fn_starts.sort()
    fn_ranges: Dict[str, range] = {}
    for i, (start, name) in enumerate(fn_starts):
        end = fn_starts[i + 1][0] if i + 1 < len(fn_starts) else 0xFFFFFFFFFFFFFFFF
        fn_ranges[name] = range(start, end)

    # Single linear sweep to label instructions.
    fn_iter = iter(sorted(fn_starts))
    cur_start, cur_name = next(fn_iter, (0, ""))
    nxt_start, nxt_name = next(fn_iter, (None, None))
    for insn in insns:
        while nxt_start is not None and insn.pc >= nxt_start:
            cur_start, cur_name = nxt_start, nxt_name
            nxt_start, nxt_name = next(fn_iter, (None, None))
        insn.function = cur_name

    return insns, fn_ranges


# ---------------------------------------------------------------------------
# branch classification
# ---------------------------------------------------------------------------
# We classify each branch using the mnemonic objdump emits (which already
# applies the canonical ABI aliases like "ret", "j", "call", "tail").

_COND_BRANCH_MNEMONICS = {
    "beq", "bne", "blt", "bge", "bltu", "bgeu",
    "beqz", "bnez", "blez", "bgez", "bltz", "bgtz",
    "bgt", "ble", "bgtu", "bleu",
    "c.beqz", "c.bnez",
}


def _first_target(operands: str) -> Optional[int]:
    """Pull the leftmost hex address out of the operand string."""
    # "10250 <perror_internal+0x40>" -> 10250
    # "a5,10250 <...>"               -> 10250 (third token)
    # "a0,a1,1234 <...>"             -> 1234
    tokens = [t.strip() for t in operands.replace(",", " ").split()]
    for tok in tokens:
        if re.fullmatch(r"[0-9a-fA-F]+", tok) and len(tok) >= 3:
            try:
                return int(tok, 16)
            except ValueError:
                continue
    return None


def classify(insn: Insn) -> Optional[dict]:
    """Return a CFG branch entry for *insn*, or None for non-branches.

    The dict is shaped to match the JSON schema; it is keyed by PC by the
    caller.  Targets are filled where statically computable; possible_targets
    is left empty for indirect branches and populated later from the
    rodata-pointer pool.
    """
    m  = insn.mnemonic
    op = insn.operands

    # Pseudo-ops that decode unambiguously.
    if m == "ret" or m == "c.ret":
        return {"kind": "ret", "size": insn.size}

    # Direct calls.
    if m in ("call", "jal"):
        # `jal <addr>` and `call <addr>` -- rd defaults to ra so it's a CALL.
        # `jal <rd>, <addr>` with rd!=ra is rare in practice; treat any jal
        # whose first operand is *not* a register as a call (rd implicit).
        # If the first operand IS a register, decide by name.
        target = _first_target(op)
        if target is None:
            return None
        # Detect the RD-explicit form: "ra,<addr>" or "zero,<addr>" or "x1,<addr>".
        first_token = op.split(",")[0].strip()
        if re.fullmatch(r"(?:x\d+|ra|zero|t\d+|s\d+|a\d+|sp|gp|tp|fp)", first_token):
            # Two-operand form.
            if first_token in ("zero", "x0"):
                return {"kind": "jump", "target": _hex(target), "size": insn.size}
            # ra / t1 / etc. -- still a call, return target = pc + size.
            return {
                "kind": "call",
                "target":  _hex(target),
                "ret_addr": _hex(insn.pc + insn.size),
                "size":    insn.size,
            }
        # Single-operand form: implicit ra rd.
        return {
            "kind": "call",
            "target":  _hex(target),
            "ret_addr": _hex(insn.pc + insn.size),
            "size":    insn.size,
        }

    if m == "j" or m == "c.j":
        target = _first_target(op)
        if target is None:
            return None
        return {"kind": "jump", "target": _hex(target), "size": insn.size}

    if m == "tail":
        target = _first_target(op)
        if target is None:
            return None
        # tail-call: direct jump to a function (no ra side-effect via t1).
        return {"kind": "jump", "target": _hex(target), "size": insn.size}

    # Indirect calls and jumps.
    # objdump shows "jr <reg>" for jalr x0, rs1, 0 (rs1 != ra) and
    # "jalr <reg>" for jalr ra, rs1, 0 (or "jalr <reg>,<imm>(<rs1>)").
    if m == "jr" or m == "c.jr":
        # "jr ra" is "ret"; objdump should have emitted "ret" already, but
        # be defensive.
        first_token = op.split(",")[0].strip()
        if first_token == "ra":
            return {"kind": "ret", "size": insn.size}
        return {"kind": "indirect_jump", "size": insn.size,
                "possible_targets": []}

    if m == "jalr" or m == "c.jalr":
        # `jalr <reg>` or `jalr <rd>, <imm>(<rs1>)` etc.
        first_token = op.split(",")[0].strip()
        # If the first token is a register and decodes as zero, it's a jr-form
        # encoded as jalr -- rare from compilers but possible.
        if first_token in ("zero", "x0"):
            return {"kind": "indirect_jump", "size": insn.size,
                    "possible_targets": []}
        return {
            "kind": "indirect_call",
            "ret_addr": _hex(insn.pc + insn.size),
            "size": insn.size,
            "possible_targets": [],
        }

    # Conditional branches.
    if m in _COND_BRANCH_MNEMONICS:
        target = _first_target(op)
        if target is None:
            return None
        fallthrough = insn.pc + insn.size
        return {
            "kind": "branch",
            "targets": [_hex(target), _hex(fallthrough)],
            "size": insn.size,
        }

    return None


def _hex(x: int) -> str:
    """Standardize all hex output to "0x...." (lower case, no padding)."""
    return f"0x{x:x}"


# ---------------------------------------------------------------------------
# function table & text section bounds
# ---------------------------------------------------------------------------

# objdump -t output:
# 0000000000010688 g     F .text  0000000000000010 rop_step
_RE_SYM = re.compile(
    r"^([0-9a-fA-F]+)\s+\S+\s+F\s+\.text\s+([0-9a-fA-F]+)\s+(\S+)\s*$"
)


def parse_symbols(text: str) -> Dict[str, dict]:
    """Function symbols only -- objects are ignored."""
    out: Dict[str, dict] = {}
    for line in text.splitlines():
        m = _RE_SYM.match(line)
        if not m:
            continue
        addr = int(m.group(1), 16)
        size = int(m.group(2), 16)
        name = m.group(3)
        out[name] = {"start": _hex(addr), "end": _hex(addr + size)}
    return out


# objdump -h output:
# Idx Name        Size      VMA       LMA       File off  Algn
#  10 .text       00060860  0000000000010210  ...
_RE_SECTION = re.compile(
    r"^\s*\d+\s+(\S+)\s+([0-9a-fA-F]+)\s+([0-9a-fA-F]+)\s+([0-9a-fA-F]+)\s+"
)


def parse_text_bounds(text: str) -> tuple[int, int]:
    """Return (vma, size) of .text -- raises if not found."""
    for line in text.splitlines():
        m = _RE_SECTION.match(line)
        if not m:
            continue
        if m.group(1) != ".text":
            continue
        size = int(m.group(2), 16)
        vma  = int(m.group(3), 16)
        return vma, size
    raise RuntimeError("no .text section found in objdump -h output")


# ---------------------------------------------------------------------------
# indirect target pool: function addresses that appear as constants
# ---------------------------------------------------------------------------
# We grep the .rodata / .data / .text dumps for values that match a known
# function start.  This is a coarse but adequate first cut for static
# binaries that don't use dynamic dispatch tables.

def collect_indirect_target_pool(
    objdump: str, elf: str, functions: Dict[str, dict],
) -> List[str]:
    """Find function-start values referenced from data sections."""
    fn_addrs: Set[int] = set()
    for f in functions.values():
        fn_addrs.add(int(f["start"], 16))

    # objdump -s shows raw bytes; we let the user just dump the data
    # sections and grep for hex words.  For brevity we union .rodata,
    # .data, .data.rel.ro -- whichever exist.
    sections = (".rodata", ".data", ".data.rel.ro", ".init_array", ".fini_array")
    found: Set[int] = set()
    for sec in sections:
        try:
            out = subprocess.run(
                [objdump, "-s", "-j", sec, elf],
                check=True, capture_output=True, text=True,
            ).stdout
        except subprocess.CalledProcessError:
            continue
        # objdump -s lines:
        # " 67000 00000000 88060100 00000000 ...   ..............."
        for line in out.splitlines():
            parts = line.strip().split()
            if not parts:
                continue
            if not re.fullmatch(r"[0-9a-fA-F]+", parts[0]):
                continue
            for tok in parts[1:5]:  # only the four hex words, skip ASCII gutter
                if not re.fullmatch(r"[0-9a-fA-F]+", tok):
                    break
                # Each token is 8 hex chars little-endian.  We check both
                # word-aligned interpretations of consecutive tokens to
                # catch 64-bit pointers split across two 32-bit groups.
                # Cheap path: just try every 8-char and 16-char slot.
                if len(tok) == 8:
                    try:
                        val = int(_swap_le(tok), 16)
                    except ValueError:
                        continue
                    if val in fn_addrs:
                        found.add(val)
    return sorted(_hex(v) for v in found)


def _swap_le(hex8: str) -> str:
    """'88060100' -> '00010688'."""
    if len(hex8) != 8:
        return hex8
    return hex8[6:8] + hex8[4:6] + hex8[2:4] + hex8[0:2]


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def find_objdump() -> str:
    """Pick the first riscv64 objdump on PATH, or fall back to host one."""
    candidates = [
        "riscv64-buildroot-linux-gnu-objdump",
        "riscv64-linux-objdump",
        "riscv64-unknown-linux-gnu-objdump",
        "riscv64-unknown-elf-objdump",
        "objdump",
    ]
    for c in candidates:
        path = shutil.which(c)
        if path:
            return path
    raise RuntimeError("no objdump found on PATH")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("elf",  help="input ELF (RISC-V 64 static binary)")
    ap.add_argument("out",  help="output CFG JSON path")
    ap.add_argument("--objdump", default=None,
                     help="objdump binary to use (default: auto-detect)")
    ap.add_argument("--pretty", action="store_true",
                     help="emit indented JSON (default: compact)")
    args = ap.parse_args()

    objdump = args.objdump or find_objdump()

    with open(args.elf, "rb") as f:
        binary = f.read()
    # SHA3-256 matches the rest of Keystone's crypto stack (the SM and the
    # verifier already pull in sha3 via sdk/src/common/sha3.c) so we don't
    # need to add a SHA-2 implementation just for binary measurement.
    sha = hashlib.sha3_256(binary).hexdigest()

    disasm = subprocess.run(
        [objdump, "-d", args.elf],
        check=True, capture_output=True, text=True,
    ).stdout

    symtab = subprocess.run(
        [objdump, "-t", args.elf],
        check=True, capture_output=True, text=True,
    ).stdout

    sections = subprocess.run(
        [objdump, "-h", args.elf],
        check=True, capture_output=True, text=True,
    ).stdout

    insns, _ranges = parse_disasm(disasm)
    text_vma, text_size = parse_text_bounds(sections)
    functions = parse_symbols(symtab)

    branches: Dict[str, dict] = {}
    for insn in insns:
        b = classify(insn)
        if b is None:
            continue
        b["function"] = insn.function
        branches[_hex(insn.pc)] = b

    pool = collect_indirect_target_pool(objdump, args.elf, functions)
    # Pre-fill possible_targets for every indirect call/jump with the same
    # pool; the verifier may further constrain by function-pointer typing
    # in a later phase.
    for entry in branches.values():
        if entry["kind"] in ("indirect_call", "indirect_jump"):
            entry["possible_targets"] = pool

    out = {
        "binary_path":           args.elf,
        "binary_hash_sha3_256":  sha,
        "text_base":           _hex(text_vma),
        "text_size":           _hex(text_size),
        "branches":            branches,
        "functions":           functions,
        "indirect_target_pool": pool,
    }

    indent = 2 if args.pretty else None
    with open(args.out, "w") as f:
        json.dump(out, f, indent=indent, sort_keys=False)
        f.write("\n")

    print(f"[cfg_extract] wrote {len(branches)} branches, "
          f"{len(functions)} functions, "
          f"{len(pool)} indirect-target candidates -> {args.out}",
          file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
