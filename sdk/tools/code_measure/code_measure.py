#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause
"""code_measure.py -- vendor-side reference for the SM's target code measurement.

The Security Monitor measures a monitored process's executable code by
walking its page table and hashing (SHA3-512) the physical bytes of the
pages actually mapped in [text_base, text_base+text_size), page by page,
in ascending-VA order (see sm/src/target_measure.c: sm_measure_code).

This tool reproduces that measurement offline from the ELF the vendor
holds, so the vendor can publish the expected code hash and the verifier
can bind the SM's independent measurement to it via
`monitor-verify --expect-code-hash <hex>`.  It must match the SM exactly:
same page granularity (RISCV_PGSIZE = 4096), same page-align-down of
text_base, same [va_base, va_base+va_size) half-open range, and zero-fill
for segment gaps (bss-style p_memsz > p_filesz), mirroring what Linux maps.

Usage:
  code_measure.py <elf> --text-base 0x10210 --text-size 0x5b1a4
  code_measure.py <elf> --from-cfg vuln-server.cfg.json
"""
from __future__ import annotations
import argparse
import hashlib
import json
import struct

PGSIZE = 0x1000


def load_segments(elf: bytes):
    """Return the PT_LOAD segments as (vaddr, offset, filesz, memsz)."""
    if elf[:4] != b"\x7fELF":
        raise SystemExit("not an ELF file")
    if elf[4] != 2:
        raise SystemExit("only ELF64 supported")
    e_phoff = struct.unpack_from("<Q", elf, 0x20)[0]
    e_phentsize = struct.unpack_from("<H", elf, 0x36)[0]
    e_phnum = struct.unpack_from("<H", elf, 0x38)[0]
    segs = []
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        p_type, p_flags, p_offset, p_vaddr, _p_paddr, p_filesz, p_memsz, _al = \
            struct.unpack_from("<IIQQQQQQ", elf, off)
        if p_type == 1:  # PT_LOAD
            segs.append((p_vaddr, p_offset, p_filesz, p_memsz))
    return segs


def byte_at(segs, elf: bytes, va: int):
    """The byte mapped at virtual address `va`, or None if unmapped."""
    for vaddr, off, filesz, memsz in segs:
        if vaddr <= va < vaddr + memsz:
            if va - vaddr < filesz:
                return elf[off + (va - vaddr)]
            return 0  # bss / zero-fill tail of the segment
    return None


def measure(elf: bytes, text_base: int, text_size: int):
    segs = load_segments(elf)
    h = hashlib.sha3_512()
    va = text_base & ~(PGSIZE - 1)          # page-align down, like the SM
    va_end = text_base + text_size
    pages = missing = 0
    while va < va_end:
        page = bytearray(PGSIZE)
        page_missing = False
        for k in range(PGSIZE):
            b = byte_at(segs, elf, va + k)
            if b is None:
                page_missing = True
                b = 0
            page[k] = b
        if page_missing:
            missing += 1
        h.update(bytes(page))
        pages += 1
        va += PGSIZE
    return h.hexdigest(), pages, missing


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("elf")
    ap.add_argument("--text-base", type=lambda s: int(s, 0))
    ap.add_argument("--text-size", type=lambda s: int(s, 0))
    ap.add_argument("--from-cfg", help="read text_base/text_size from a cfg.json")
    args = ap.parse_args()

    text_base, text_size = args.text_base, args.text_size
    if args.from_cfg:
        cfg = json.load(open(args.from_cfg))
        text_base = int(cfg["text_base"], 0)
        text_size = int(cfg["text_size"], 0)
    if text_base is None or text_size is None:
        ap.error("supply --text-base/--text-size or --from-cfg")

    elf = open(args.elf, "rb").read()
    digest, pages, missing = measure(elf, text_base, text_size)
    print(digest)
    if missing:
        import sys
        print(f"# warning: {missing}/{pages} pages unmapped in the ELF over "
              f"[{text_base:#x},{text_base+text_size:#x})", file=sys.stderr)


if __name__ == "__main__":
    main()
