"""Machine-code Intel CET landing-pad (ENDBR64 / ENDBR32) verification.

The GNU property note advertises *intent*; this scanner verifies the actual
instruction stream. A binary can claim IBT in ``.note.gnu.property`` while
third-party objects linked into it lack filenames' endbr prologues, which is
exactly the mismatch that trips ``#CP`` at runtime. Coverage is computed over
defined ``STT_FUNC``/``STT_GNU_IFUNC`` symbols resolved through the dynamic
symbol table when section headers are stripped.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from pathlib import Path

from .elf_parser import (
    PF_X,
    PT_LOAD,
    STT_FUNC,
    STT_GNU_IFUNC,
    ElfBinary,
)

ENDBR64 = b"\xf3\x0f\x1e\xfa"
ENDBR32 = b"\xf3\x0f\x1e\xfb"
X86_MACHINES = {3, 62}  # EM_386, EM_X86_64


@dataclass
class CfiReport:
    path: str
    arch: str
    arch_supported: bool
    note_present: bool
    note_cet_ibt: bool
    note_cet_shstk: bool
    exec_bytes_scanned: int
    endbr_total_occurrences: int
    defined_functions: int
    functions_with_endbr_prologue: int
    prologue_coverage_pct: float
    missing_prologue_examples: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


def _vaddr_to_offset(elf: ElfBinary, vaddr: int) -> int | None:
    for seg in elf.segments:
        if seg.p_type == PT_LOAD and (seg.p_flags & PF_X):
            if seg.p_vaddr <= vaddr < seg.p_vaddr + seg.p_filesz:
                return seg.p_offset + (vaddr - seg.p_vaddr)
    return None


def analyze_cfi(elf: ElfBinary) -> CfiReport:
    raw = elf.raw or Path(elf.path).read_bytes()
    supported = elf.machine_id in X86_MACHINES
    opcode = ENDBR64 if elf.bits == 64 else ENDBR32

    exec_bytes = 0
    total_endbr = 0
    for seg in elf.segments:
        if seg.p_type == PT_LOAD and (seg.p_flags & PF_X):
            end = min(len(raw), seg.p_offset + seg.p_filesz)
            if end <= seg.p_offset:
                continue
            blob = raw[seg.p_offset : end]
            exec_bytes += len(blob)
            total_endbr += blob.count(opcode)

    seen_addrs: set[int] = set()
    func_total = 0
    func_with_endbr = 0
    missing: list[str] = []

    if supported:
        for sym in elf.symbols:
            if sym.sym_type not in (STT_FUNC, STT_GNU_IFUNC):
                continue
            if sym.shndx == 0 or sym.value == 0 or sym.value in seen_addrs:
                continue
            seen_addrs.add(sym.value)

            foff = _vaddr_to_offset(elf, sym.value)
            if foff is None or foff + 4 > len(raw):
                continue
            func_total += 1
            if raw[foff : foff + 4] == opcode:
                func_with_endbr += 1
            elif len(missing) < 10:
                missing.append(sym.name)

    pct = (100.0 * func_with_endbr / func_total) if func_total > 0 else 0.0
    return CfiReport(
        path=elf.path,
        arch=elf.machine,
        arch_supported=supported,
        note_present=elf.has_cet_note,
        note_cet_ibt=elf.cet_ibt,
        note_cet_shstk=elf.cet_shstk,
        exec_bytes_scanned=exec_bytes,
        endbr_total_occurrences=total_endbr,
        defined_functions=func_total,
        functions_with_endbr_prologue=func_with_endbr,
        prologue_coverage_pct=round(pct, 1),
        missing_prologue_examples=missing,
    )
