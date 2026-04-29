/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Minimal crt0 for Keystone eapps.
 *
 * The eyrie runtime jumps directly to the eapp's ELF entry without
 * setting up gp, sp, or any of the C startup state.  Default RISC-V
 * linker relaxation rewrites absolute loads of nearby globals into
 * gp-relative loads, so leaving gp at zero faults the moment the
 * eapp's BSS grows past a few KiB and a relaxed access lands within
 * gp's ±2 KiB window.
 *
 * This file provides a small _start that:
 *   1. initialises gp from the linker symbol __global_pointer$, and
 *   2. tail-calls main, falling back to EAPP_RETURN with the return
 *      value if main ever returns normally.
 *
 * Placed in .text._start so it sits at the front of .text and the
 * default ELF entry resolves to it.
 */
.section .text._start, "ax"
.globl _start
.type _start, @function
_start:
.option push
.option norelax
    la      gp, __global_pointer$
.option pop
    call    main
    /* main's return value is already in a0; treat it as the eapp
     * return code and hand off to the EAPP_RETURN ecall trampoline. */
    tail    EAPP_RETURN
.size _start, .-_start
