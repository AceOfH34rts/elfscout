"""Security mitigation evaluation and symbol surface categorization."""

from __future__ import annotations

from dataclasses import asdict, dataclass

from .elf_parser import (
    DF_1_NOW,
    DF_1_PIE,
    DF_BIND_NOW,
    PF_W,
    PF_X,
    PT_GNU_RELRO,
    PT_GNU_STACK,
    PT_LOAD,
    SHT_SYMTAB,
    ElfBinary,
)

UNCHECKED_MEM_APIS = {
    "gets",
    "strcpy",
    "strcat",
    "sprintf",
    "vsprintf",
    "scanf",
    "__isoc99_scanf",
}

ALLOCATOR_APIS = {"malloc", "calloc", "realloc", "free", "aligned_alloc"}
SANDBOX_SYS_APIS = {"system", "execve", "popen", "mprotect", "mmap", "seccomp", "prctl", "ptrace"}


@dataclass
class AuditReport:
    path: str
    arch: str
    bits: int
    elf_type: str
    entry: str
    build_id: str | None
    interpreter: str | None
    relro: str
    canary: bool
    nx: bool
    pie: str
    cet_ibt: bool
    cet_shstk: bool
    rwx_segments: int
    stripped: bool
    fortified_symbols: list[str]
    unchecked_apis: list[str]
    allocator_apis: list[str]
    system_apis: list[str]
    rpath_risk: str | None
    score: int
    findings: list[str]

    def to_dict(self) -> dict:
        return asdict(self)


def _clean_sym(name: str) -> str:
    return name.split("@", 1)[0]


def audit_binary(elf: ElfBinary) -> AuditReport:
    sym_names = {_clean_sym(s.name) for s in elf.symbols}

    # 1. RELRO
    has_relro = any(ph.p_type == PT_GNU_RELRO for ph in elf.segments)
    bind_now = (
        elf.has_bind_now_tag
        or bool(elf.dt_flags & DF_BIND_NOW)
        or bool(elf.dt_flags_1 & DF_1_NOW)
    )
    if has_relro and bind_now:
        relro = "Full"
    elif has_relro:
        relro = "Partial"
    else:
        relro = "None"

    # 2. Stack Canary
    canary = bool(sym_names & {"__stack_chk_fail", "__stack_chk_guard", "__intel_security_cookie"})

    # 3. NX (No-Execute stack)
    gnu_stack = next((ph for ph in elf.segments if ph.p_type == PT_GNU_STACK), None)
    nx = True if gnu_stack is None else not bool(gnu_stack.p_flags & PF_X)

    # 4. PIE
    if elf.elf_type == "DYN":
        if (elf.dt_flags_1 & DF_1_PIE) or elf.interpreter is not None:
            pie = "Enabled"
        else:
            pie = "DSO"
    elif elf.elf_type == "EXEC":
        pie = "Disabled"
    else:
        pie = elf.elf_type

    # 5. RWX loadable segments
    rwx_count = sum(
        1 for ph in elf.segments if ph.p_type == PT_LOAD and (ph.p_flags & (PF_W | PF_X)) == (PF_W | PF_X)
    )

    # 6. Stripped status
    stripped = not any(sec.sh_type == SHT_SYMTAB for sec in elf.sections)

    # 7. Symbol surface
    fortified = sorted(s for s in sym_names if s.startswith("__") and s.endswith("_chk"))
    unchecked = sorted(sym_names & UNCHECKED_MEM_APIS)
    alloc_syms = sorted(sym_names & ALLOCATOR_APIS)
    sys_syms = sorted(sym_names & SANDBOX_SYS_APIS)

    # 8. RPATH / RUNPATH risk check
    rpath_risk = None
    for tag_name, val in (("RPATH", elf.rpath), ("RUNPATH", elf.runpath)):
        if val:
            parts = val.split(":")
            if any(p in ("", ".", "$ORIGIN") or p.startswith(".") for p in parts):
                rpath_risk = f"Writable/relative {tag_name}: {val}"
            else:
                rpath_risk = f"Custom {tag_name}: {val}"

    # 9. Score & engineering notes
    score = 0
    findings: list[str] = []

    if relro == "Full":
        score += 25
    elif relro == "Partial":
        score += 12
        findings.append("Partial RELRO: .got.plt remains writable for lazy symbol resolution.")
    else:
        findings.append("No RELRO: Global Offset Table and dynamic sections are writable.")

    if canary:
        score += 20
    else:
        findings.append("No stack canary symbol (__stack_chk_fail) detected in symbol tables.")

    if nx:
        score += 25
    else:
        findings.append("Executable stack (PT_GNU_STACK has PF_X) enables stack code execution.")

    if pie in ("Enabled", "DSO"):
        score += 20
    else:
        findings.append(f"Position-Independent Executable disabled (fixed base entry {elf.entry:#x}).")

    if fortified:
        score += 5
    if elf.cet_ibt or elf.cet_shstk:
        score += 5

    if rwx_count > 0:
        score = max(0, score - 20)
        findings.append(f"Detected {rwx_count} RWX PT_LOAD segment(s) violating W^X.")

    if unchecked:
        findings.append(f"Imports unbounded libc routines: {', '.join(unchecked)}.")

    if rpath_risk and "Writable/relative" in rpath_risk:
        score = max(0, score - 15)
        findings.append(rpath_risk)

    return AuditReport(
        path=elf.path,
        arch=elf.machine,
        bits=elf.bits,
        elf_type=elf.elf_type,
        entry=hex(elf.entry),
        build_id=elf.build_id,
        interpreter=elf.interpreter,
        relro=relro,
        canary=canary,
        nx=nx,
        pie=pie,
        cet_ibt=elf.cet_ibt,
        cet_shstk=elf.cet_shstk,
        rwx_segments=rwx_count,
        stripped=stripped,
        fortified_symbols=fortified,
        unchecked_apis=unchecked,
        allocator_apis=alloc_syms,
        system_apis=sys_syms,
        rpath_risk=rpath_risk,
        score=min(100, score),
        findings=findings,
    )
