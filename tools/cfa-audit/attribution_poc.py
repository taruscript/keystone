#!/usr/bin/env python3
"""Executable model of the pre-TVM CTR attribution bug.

This is not a hardware CTR emulator.  It models only the property used by
ctr_snapshot_take(): branches accumulate in one per-hart window, and an
M-mode snapshot assigns the *current* satp to every entry in that window.
Delegated traps and an S-mode satp write do not invoke the snapshot hook.
"""

from dataclasses import dataclass


@dataclass(frozen=True)
class Branch:
    source: int
    actual_satp: int


@dataclass(frozen=True)
class Frame:
    tag_satp: int
    entries: tuple[Branch, ...]


class PreTvmCollector:
    def __init__(self, satp: int):
        self.satp = satp
        self.ctr: list[Branch] = []

    def user_branch(self, source: int) -> None:
        self.ctr.append(Branch(source, self.satp))

    def delegated_trap(self) -> None:
        pass  # U -> S; no M-mode hook

    def s_mode_write_satp(self, satp: int) -> None:
        self.satp = satp  # legal while mstatus.TVM == 0

    def m_mode_trap(self) -> Frame:
        frame = Frame(self.satp, tuple(self.ctr))
        self.ctr.clear()
        return frame


class TvmCollector(PreTvmCollector):
    def s_mode_write_satp(self, satp: int) -> Frame:
        # TVM turns the write into an M-mode illegal-instruction trap.  The
        # trap-entry hook closes the old window before M-mode emulates csrw.
        old_frame = self.m_mode_trap()
        self.satp = satp
        return old_frame


def main() -> None:
    satp_a = 0x8000_0000_0001_0000
    satp_b = 0x8000_0000_0002_0000
    pc_a = 0x0000_0000_0001_0100
    pc_b = 0x0000_0000_0040_0100

    vulnerable = PreTvmCollector(satp_a)
    vulnerable.user_branch(pc_a)
    vulnerable.delegated_trap()
    vulnerable.s_mode_write_satp(satp_b)
    vulnerable.user_branch(pc_b)
    mixed = vulnerable.m_mode_trap()

    assert mixed.tag_satp == satp_b
    assert {entry.actual_satp for entry in mixed.entries} == {satp_a, satp_b}
    print("pre-TVM: one frame tagged B contains branches from A and B")

    mediated = TvmCollector(satp_a)
    mediated.user_branch(pc_a)
    mediated.delegated_trap()
    frame_a = mediated.s_mode_write_satp(satp_b)
    mediated.user_branch(pc_b)
    frame_b = mediated.m_mode_trap()

    assert frame_a.tag_satp == satp_a
    assert {entry.actual_satp for entry in frame_a.entries} == {satp_a}
    assert frame_b.tag_satp == satp_b
    assert {entry.actual_satp for entry in frame_b.entries} == {satp_b}
    print("with TVM: the satp write splits A and B into separate frames")


if __name__ == "__main__":
    main()
