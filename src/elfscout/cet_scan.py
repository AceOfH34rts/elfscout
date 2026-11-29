"""Machine-code Intel CET landing-pad (ENDBR64 / ENDBR32) verification."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from pathlib import Path

from .elf_parser import PF_X, PT_LOAD, ElfBinary

ENDBR64 = b"\xf3\x0f\x1e\xfa"
ENDBR32 = b"\xf3\x0f\x1e\xfb"
STT_FUNC = 2


@dataclass
class CfiReport:
    path: str
    arch: str
    note_cet_ibt: bool
    note_cet_shstk: bool
    exec_bytes_scanned: int
    endbr_total_occurrences: int
    defined_functions: int
    functions_with_endbr_prologue: int
    prologue_coverage_pct: float

    def to_dict(self) -> dict:
        return asdict(self)


def _vaddr_to_offset(elf: ElfBinary, vaddr: int) -> int | None:
    for seg in elf.segments:
        if seg.p_type == PT_LOAD and (seg.p_flags & PF_X):
            if seg.p_vaddr <= vaddr < seg.p_vaddr + seg.p_filesz:
                return seg.p_offset + (vaddr - seg.p_vaddr)
    return None


def analyze_cfi(elf: ElfBinary) -> CfiReport:
    raw = Path(elf.path).read_bytes()
    opcode = ENDBR64 if elf.bits == 64 else ENDBR32

    exec_bytes = 0
    total_endbr = 0
    for seg in elf.segments:
        if seg.p_type == PT_LOAD and (seg.p_flags & PF_X):
            end = min(len(raw), seg.p_offset + seg.p_filesz)
            blob = raw[seg.p_offset : end]
            exec_bytes += len(blob)
            total_endbr += blob.count(opcode)

    seen_addrs: set[int] = set()
    func_total = 0
    func_with_endbr = 0

    for sym in elf.symbols:
        if sym.sym_type != STT_FUNC or sym.shndx == 0 or sym.value == 0:
            continue
        if sym.value in seen_addrs:
            continue
        seen_addrs.add(sym.value)

        foff = _vaddr_to_offset(elf, sym.value)
        if foff is None or foff + 4 > len(raw):
            continue
        func_total += 1
        if raw[foff : foff + 4] == opcode:
            func_with_endbr += 1

    pct = (100.0 * func_with_endbr / func_total) if func_total > 0 else 0.0
    return CfiReport(
        path=elf.path,
        arch=elf.machine,
        note_cet_ibt=elf.cet_ibt,
        note_cet_shstk=elf.cet_shstk,
        exec_bytes_scanned=exec_bytes,
        endbr_total_occurrences=total_endbr,
        defined_functions=func_total,
        functions_with_endbr_prologue=func_with_endbr,
        prologue_coverage_pct=round(pct, 1),
    )
