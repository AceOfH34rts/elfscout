"""Security mitigation evaluation and symbol surface categorization.

Every finding is emitted as a structured :class:`Issue` so the text renderer,
the JSON report and the SARIF policy engine all read from one source of truth
instead of re-deriving severity in three places.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field

from .elf_parser import (
    DF_1_NOW,
    DF_1_PIE,
    DF_BIND_NOW,
    PF_W,
    PF_X,
    PT_GNU_RELRO,
    PT_GNU_STACK,
    PT_LOAD,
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
    "stpcpy",
    "wcscpy",
    "wcscat",
    "getwd",
    "realpath",
}

ALLOCATOR_APIS = {
    "malloc",
    "calloc",
    "realloc",
    "reallocarray",
    "free",
    "aligned_alloc",
    "posix_memalign",
    "memalign",
    "valloc",
}

SANDBOX_SYS_APIS = {
    "system",
    "execve",
    "execv",
    "execvp",
    "execl",
    "popen",
    "mprotect",
    "mmap",
    "seccomp",
    "prctl",
    "ptrace",
    "dlopen",
    "dlsym",
}

SEVERITY_ORDER = {"note": 1, "warning": 2, "error": 3}

# Weighted additive rubric. The weights sum to 100 so score == earned points.
WEIGHTS = {
    "relro_full": 20,
    "relro_partial": 10,
    "canary": 15,
    "nx": 20,
    "pie": 20,
    "pie_dso": 10,
    "fortify": 10,
    "cet_ibt": 5,
    "cet_shstk": 5,
    "wx_clean": 5,
}


@dataclass
class Issue:
    id: str
    severity: str
    message: str

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class AuditReport:
    path: str
    arch: str
    bits: int
    elf_type: str
    osabi: str
    entry: str
    build_id: str | None
    sha256: str
    file_size: int
    interpreter: str | None
    relro: str
    canary: bool
    nx: bool
    nx_state: str
    pie: str
    cet_ibt: bool
    cet_shstk: bool
    has_cet_note: bool
    rwx_segments: int
    stripped: bool
    has_section_headers: bool
    setuid: bool
    setgid: bool
    textrel: bool
    soname: str | None
    needed_libs: list[str]
    rpath: str | None
    runpath: str | None
    rpath_risk: str | None
    fortified_symbols: list[str]
    unchecked_apis: list[str]
    allocator_apis: list[str]
    system_apis: list[str]
    dynamic_symbols: int
    static_symbols: int
    relocations: int
    plt_relocations: int
    text_relocations: int
    error_count: int
    warning_count: int
    note_count: int
    score: int
    score_breakdown: dict[str, int]
    findings: list[str]
    issues: list[Issue] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


def _clean_sym(name: str) -> str:
    return name.split("@", 1)[0]


def _classify_path(tag: str, value: str, privileged: bool) -> tuple[str, str] | None:
    """Return (severity, message) for an RPATH/RUNPATH value, or None if safe."""
    parts = [part for part in value.split(":") if part]
    if not parts:
        return ("warning", f"Empty {tag} entry resolves to the current directory.")

    has_origin = any("$ORIGIN" in p or "${ORIGIN}" in p for p in parts)
    relative = [p for p in parts if not p.startswith("/") and not p.startswith("$ORIGIN")]

    if relative:
        return (
            "error" if privileged else "warning",
            f"{tag} contains relative/current-directory entries: {value}",
        )
    if has_origin and privileged:
        return (
            "error",
            f"{tag} uses $ORIGIN on a privileged binary (AT_SECURE strips trust): {value}",
        )
    if has_origin:
        return ("note", f"{tag} uses $ORIGIN (safe only if the origin directory is trusted): {value}")
    return ("note", f"{tag} points at a non-standard search path: {value}")


def audit_binary(elf: ElfBinary) -> AuditReport:
    sym_names = {_clean_sym(s.name) for s in elf.symbols}
    privileged = elf.setuid or elf.setgid
    issues: list[Issue] = []
    breakdown: dict[str, int] = {}

    # ---- RELRO --------------------------------------------------------------
    has_relro = any(ph.p_type == PT_GNU_RELRO for ph in elf.segments)
    bind_now = (
        elf.has_bind_now_tag
        or bool(elf.dt_flags & DF_BIND_NOW)
        or bool(elf.dt_flags_1 & DF_1_NOW)
    )
    if has_relro and bind_now:
        relro = "Full"
        breakdown["relro_full"] = WEIGHTS["relro_full"]
    elif has_relro:
        relro = "Partial"
        breakdown["relro_partial"] = WEIGHTS["relro_partial"]
        issues.append(
            Issue(
                "ELF001",
                "warning",
                "Partial RELRO: .got.plt stays writable for lazy symbol resolution.",
            )
        )
    else:
        relro = "None"
        issues.append(
            Issue(
                "ELF001",
                "error",
                "No RELRO: the Global Offset Table and dynamic sections remain writable.",
            )
        )

    # ---- Stack canary -------------------------------------------------------
    canary = bool(
        sym_names
        & {"__stack_chk_fail", "__stack_chk_fail_local", "__stack_chk_guard"}
    )
    if canary:
        breakdown["canary"] = WEIGHTS["canary"]
    else:
        issues.append(
            Issue(
                "ELF002",
                "warning",
                "No stack protector symbol (__stack_chk_fail) found in the symbol tables.",
            )
        )

    # ---- NX / PT_GNU_STACK --------------------------------------------------
    # A missing PT_GNU_STACK is not proof of NX. Legacy loaders fall back to an
    # executable stack, so the honest answer is "unknown", not "enabled".
    gnu_stack = next((ph for ph in elf.segments if ph.p_type == PT_GNU_STACK), None)
    if gnu_stack is None:
        nx_state = "unknown"
        nx = False
        issues.append(
            Issue(
                "ELF009",
                "warning",
                "No PT_GNU_STACK program header: stack executability is loader-dependent "
                "and may default to executable.",
            )
        )
    elif gnu_stack.p_flags & PF_X:
        nx_state = "disabled"
        nx = False
        issues.append(
            Issue(
                "ELF003",
                "error",
                "Executable stack (PT_GNU_STACK carries PF_X) allows code execution from the stack.",
            )
        )
    else:
        nx_state = "enabled"
        nx = True
        breakdown["nx"] = WEIGHTS["nx"]

    # ---- PIE ----------------------------------------------------------------
    if elf.elf_type == "DYN":
        if (elf.dt_flags_1 & DF_1_PIE) or elf.interpreter is not None:
            pie = "Enabled"
            breakdown["pie"] = WEIGHTS["pie"]
        else:
            pie = "DSO"
            breakdown["pie_dso"] = WEIGHTS["pie_dso"]
    elif elf.elf_type == "EXEC":
        pie = "Disabled"
        issues.append(
            Issue(
                "ELF004",
                "warning",
                f"Position-independent executable disabled (fixed base entry {elf.entry:#x}).",
            )
        )
    else:
        pie = elf.elf_type

    # ---- W^X ----------------------------------------------------------------
    rwx_count = sum(
        1
        for ph in elf.segments
        if ph.p_type == PT_LOAD and (ph.p_flags & (PF_W | PF_X)) == (PF_W | PF_X)
    )
    if rwx_count:
        issues.append(
            Issue(
                "ELF005",
                "error",
                f"{rwx_count} PT_LOAD segment(s) are simultaneously writable and executable.",
            )
        )
    else:
        breakdown["wx_clean"] = WEIGHTS["wx_clean"]

    # ---- Stripping & symbol surface ----------------------------------------
    fortified = sorted(s for s in sym_names if s.startswith("__") and s.endswith("_chk"))
    unchecked = sorted(sym_names & UNCHECKED_MEM_APIS)
    alloc_syms = sorted(sym_names & ALLOCATOR_APIS)
    sys_syms = sorted(sym_names & SANDBOX_SYS_APIS)

    if fortified:
        breakdown["fortify"] = WEIGHTS["fortify"]
    else:
        issues.append(
            Issue(
                "ELF013",
                "note",
                "No FORTIFY_SOURCE *_chk imports detected (binary may be uninstrumented "
                "or statically linked).",
            )
        )

    if unchecked:
        issues.append(
            Issue(
                "ELF006",
                "warning" if not privileged else "error",
                f"Imports bounds-unchecked libc routines: {', '.join(unchecked)}.",
            )
        )

    # ---- CET ----------------------------------------------------------------
    if elf.cet_ibt:
        breakdown["cet_ibt"] = WEIGHTS["cet_ibt"]
    if elf.cet_shstk:
        breakdown["cet_shstk"] = WEIGHTS["cet_shstk"]
    if not elf.has_cet_note:
        issues.append(
            Issue(
                "ELF014",
                "note",
                "No GNU property note (NT_GNU_PROPERTY_TYPE_0): CET IBT/SHSTK not advertised.",
            )
        )
    elif not (elf.cet_ibt or elf.cet_shstk):
        issues.append(
            Issue(
                "ELF014",
                "note",
                "GNU property note present but advertises neither IBT nor SHSTK.",
            )
        )

    # ---- TEXTREL ------------------------------------------------------------
    if elf.textrel:
        issues.append(
            Issue(
                "ELF008",
                "error",
                f"Text relocations present ({elf.text_relocations} relocation(s) patch "
                "non-writable executable regions), forcing a writable text segment.",
            )
        )

    # ---- RPATH / RUNPATH ----------------------------------------------------
    rpath_risk = None
    for tag_name, val in (("RPATH", elf.rpath), ("RUNPATH", elf.runpath)):
        if not val:
            continue
        verdict = _classify_path(tag_name, val, privileged)
        if verdict is None:
            continue
        severity, message = verdict
        rpath_risk = message
        issue_id = "ELF007" if severity in ("warning", "error") else "ELF010"
        issues.append(Issue(issue_id, severity, message))

    if privileged:
        issues.append(
            Issue(
                "ELF011",
                "note",
                "Binary is setuid/setgid: runs under AT_SECURE with a sanitized environment.",
            )
        )

    if not elf.has_section_headers:
        issues.append(
            Issue(
                "ELF012",
                "note",
                "Section headers removed: dynamic tags, symbols and relocations were "
                "recovered from PT_DYNAMIC and the hash tables.",
            )
        )

    # ---- Deterministic ordering & text mirror ------------------------------
    issues.sort(key=lambda it: (-SEVERITY_ORDER.get(it.severity, 0), it.id))
    findings = [f"[{it.severity}] {it.message}" for it in issues]
    counts = {sev: sum(1 for it in issues if it.severity == sev) for sev in SEVERITY_ORDER}

    return AuditReport(
        path=elf.path,
        arch=elf.machine,
        bits=elf.bits,
        elf_type=elf.elf_type,
        osabi=elf.osabi,
        entry=hex(elf.entry),
        build_id=elf.build_id,
        sha256=elf.sha256,
        file_size=elf.file_size,
        interpreter=elf.interpreter,
        relro=relro,
        canary=canary,
        nx=nx,
        nx_state=nx_state,
        pie=pie,
        cet_ibt=elf.cet_ibt,
        cet_shstk=elf.cet_shstk,
        has_cet_note=elf.has_cet_note,
        rwx_segments=rwx_count,
        stripped=elf.stripped,
        has_section_headers=elf.has_section_headers,
        setuid=elf.setuid,
        setgid=elf.setgid,
        textrel=elf.textrel,
        soname=elf.soname,
        needed_libs=sorted(elf.needed_libs),
        rpath=elf.rpath,
        runpath=elf.runpath,
        rpath_risk=rpath_risk,
        fortified_symbols=fortified,
        unchecked_apis=unchecked,
        allocator_apis=alloc_syms,
        system_apis=sys_syms,
        dynamic_symbols=len(elf.dynamic_symbols),
        static_symbols=len(elf.static_symbols),
        relocations=len(elf.relocations),
        plt_relocations=elf.plt_relocations,
        text_relocations=elf.text_relocations,
        error_count=counts["error"],
        warning_count=counts["warning"],
        note_count=counts["note"],
        score=min(100, sum(breakdown.values())),
        score_breakdown=breakdown,
        findings=findings,
        issues=issues,
    )
