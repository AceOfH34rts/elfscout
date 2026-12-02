"""Command-line interface for elfscout.

Exit codes are stable and CI-friendly:

* ``0`` — success (all binaries parsed, policy satisfied)
* ``1`` — one or more binaries could not be parsed
* ``2`` — policy gate failed (``--min-score`` / ``--fail-on`` / ``--fail-under``)
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .auditor import SEVERITY_ORDER, AuditReport, audit_binary
from .cet_scan import analyze_cfi
from .elf_parser import SHT_MAP_FALLBACK, parse_elf
from .sarif import build_sarif

_SEV = {"error": 3, "warning": 2, "note": 1, "none": 0}


def _badge(ok: bool, yes: str = "Enabled", no: str = "Disabled", no_color: bool = False) -> str:
    if no_color:
        return yes if ok else no
    col = "\033[1;32m" if ok else "\033[1;31m"
    return f"{col}{yes if ok else no}\033[0m"


def _paint(text: str, code: str, no_color: bool) -> str:
    return text if no_color else f"\033[{code}m{text}\033[0m"


def _print_audit(rep: AuditReport, no_color: bool) -> None:
    c_hdr = "" if no_color else "\033[1;36m"
    c_yel = "" if no_color else "\033[1;33m"
    c_rst = "" if no_color else "\033[0m"

    print(f"{c_hdr}=== elfscout Binary Security Audit: {rep.path} ==={c_rst}")
    print(f"  Architecture : {rep.arch} ({rep.bits}-bit, {rep.elf_type}, {rep.osabi})")
    print(f"  Entry Point  : {rep.entry}")
    print(f"  Interpreter  : {rep.interpreter or 'statically linked / none'}")
    print(f"  GNU Build-ID : {rep.build_id or 'none'}")
    print(f"  SHA-256      : {rep.sha256}")
    print(f"  Symbols      : {'Stripped' if rep.stripped else 'Not Stripped'}"
          f" (dynsym={rep.dynamic_symbols}, symtab={rep.static_symbols})")
    print(f"  Sections     : {'present' if rep.has_section_headers else 'removed (PT_DYNAMIC recovery)'}")
    if rep.setuid or rep.setgid:
        flags = ",".join(f for f, on in (("setuid", rep.setuid), ("setgid", rep.setgid)) if on)
        print(f"  Privilege    : {flags}")
    print()
    print(f"{c_hdr}--[ Compiler & Linker Mitigations ]--{c_rst}")
    relro_ok = rep.relro == "Full"
    relro_str = rep.relro if no_color else (
        f"\033[1;32m{rep.relro}\033[0m" if relro_ok
        else (f"\033[1;33m{rep.relro}\033[0m" if rep.relro == "Partial" else "\033[1;31mNone\033[0m")
    )
    print(f"  RELRO        : {relro_str}")
    print(f"  Stack Canary : {_badge(rep.canary, no_color=no_color)}")
    if rep.nx_state == "unknown":
        print(f"  NX (W^X)     : {_paint('Unknown', '1;33', no_color)}")
    else:
        print(f"  NX (W^X)     : {_badge(rep.nx, no_color=no_color)}")
    print(f"  PIE          : {_badge(rep.pie in ('Enabled', 'DSO'), rep.pie, rep.pie, no_color=no_color)}")
    cet_parts = []
    if rep.cet_ibt:
        cet_parts.append("IBT")
    if rep.cet_shstk:
        cet_parts.append("SHSTK")
    print(f"  Intel CET    : {', '.join(cet_parts) if cet_parts else 'None'}"
          f"{'' if rep.has_cet_note else ' (no property note)'}")
    print(f"  RWX Segments : {rep.rwx_segments}")
    print(f"  TEXTREL      : {'Yes' if rep.textrel else 'No'}")
    print(f"  FORTIFY      : {len(rep.fortified_symbols)} fortified *_chk symbol(s)")
    print(f"  Relocations  : {rep.relocations} total, {rep.plt_relocations} PLT, "
          f"{rep.text_relocations} text")
    print(f"  Posture Score: {rep.score}/100 "
          f"(errors={rep.error_count}, warnings={rep.warning_count}, notes={rep.note_count})")

    if rep.score_breakdown:
        earned = ", ".join(f"{k}={v}" for k, v in sorted(rep.score_breakdown.items()))
        print(f"  Score Detail : {earned}")

    if rep.needed_libs:
        print(f"\n{c_hdr}--[ Dynamic Dependencies ]--{c_rst}")
        print(f"  NEEDED       : {', '.join(rep.needed_libs)}")
        if rep.soname:
            print(f"  SONAME       : {rep.soname}")
        if rep.rpath:
            print(f"  RPATH        : {rep.rpath}")
        if rep.runpath:
            print(f"  RUNPATH      : {rep.runpath}")

    if rep.allocator_apis or rep.system_apis or rep.unchecked_apis:
        print(f"\n{c_hdr}--[ Imported API Surface ]--{c_rst}")
        if rep.unchecked_apis:
            print(f"  Unbounded IO : {', '.join(rep.unchecked_apis)}")
        if rep.allocator_apis:
            print(f"  Heap API     : {', '.join(rep.allocator_apis)}")
        if rep.system_apis:
            print(f"  System API   : {', '.join(rep.system_apis)}")

    if rep.findings:
        print(f"\n{c_yel}--[ Audit Findings ]--{c_rst}")
        for item in rep.findings:
            print(f"  * {item}")
    else:
        print(f"\n{_paint('No findings: every checked mitigation is present.', '1;32', no_color)}")


def _print_batch_table(reports: list[AuditReport]) -> None:
    print(
        f"{'Binary':<26} {'Arch':<8} {'RELRO':<8} {'Canary':<7} "
        f"{'NX':<8} {'PIE':<9} {'CET':<11} {'E/W':>5} {'Score':>7}"
    )
    print("-" * 100)
    for r in reports:
        name = Path(r.path).name[:25]
        cet = ",".join(
            [x for x, ok in (("IBT", r.cet_ibt), ("SHSTK", r.cet_shstk)) if ok]
        ) or "None"
        nx = r.nx_state if r.nx_state == "unknown" else ("Yes" if r.nx else "No")
        print(
            f"{name:<26} {r.arch:<8} {r.relro:<8} "
            f"{('Yes' if r.canary else 'No'):<7} {nx:<8} "
            f"{r.pie:<9} {cet:<11} {r.error_count}/{r.warning_count:<4} {r.score:>3}/100"
        )


def _policy_failure(reports: list[AuditReport], min_score: int, fail_on: str) -> bool:
    if any(r.score < min_score for r in reports):
        return True
    threshold = _SEV.get(fail_on, 0)
    if threshold == 0:
        return False
    for rep in reports:
        for issue in rep.issues:
            if SEVERITY_ORDER.get(issue.severity, 0) >= threshold:
                return True
    return False


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="elfscout",
        description="Static ELF32/ELF64 binary hardening auditor, CET verifier & SARIF engine",
    )
    parser.add_argument("-V", "--version", action="version", version=f"elfscout {__version__}")
    parser.add_argument("--no-color", action="store_true", help="Disable ANSI colors")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_audit = sub.add_parser("audit", help="Audit compiler mitigations across one or more binaries")
    p_audit.add_argument("binaries", nargs="+", help="Path(s) to target ELF file(s)")
    out = p_audit.add_mutually_exclusive_group()
    out.add_argument("--json", action="store_true", help="Emit JSON report")
    out.add_argument("--sarif", action="store_true", help="Emit OASIS SARIF 2.1.0 report")
    gate = p_audit.add_mutually_exclusive_group()
    gate.add_argument("--min-score", type=int, default=0, help="Exit 2 if any binary scores < N")
    gate.add_argument(
        "--fail-on",
        choices=("none", "note", "warning", "error"),
        default="none",
        help="Exit 2 if any finding reaches this severity (default: none)",
    )

    p_cfi = sub.add_parser("cfi", help="Verify Intel CET ENDBR64/ENDBR32 function prologue coverage")
    p_cfi.add_argument("binary", help="Path to target ELF file")
    p_cfi.add_argument("--json", action="store_true", help="Emit JSON CFI report")
    p_cfi.add_argument(
        "--fail-under",
        type=float,
        default=None,
        metavar="PCT",
        help="Exit 2 if ENDBR prologue coverage is below this percentage",
    )

    p_sec = sub.add_parser("sections", help="List ELF sections and virtual addresses")
    p_sec.add_argument("binary", help="Path to target ELF file")
    p_sec.add_argument("--json", action="store_true", help="Emit JSON section list")

    p_sym = sub.add_parser("symbols", help="List symbol table entries")
    p_sym.add_argument("binary", help="Path to target ELF file")
    p_sym.add_argument("-f", "--filter", default="", help="Case-insensitive substring filter")
    p_sym.add_argument(
        "-t",
        "--type",
        default="",
        help="Filter by symbol type (FUNC, OBJECT, TLS, ...) or table (dynsym/symtab)",
    )
    p_sym.add_argument("--json", action="store_true", help="Emit JSON symbol list")

    return parser


def _audit_command(args: argparse.Namespace) -> int:
    reports: list[AuditReport] = []
    failures = 0
    for target in args.binaries:
        try:
            reports.append(audit_binary(parse_elf(target)))
        except (OSError, ValueError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            failures += 1

    if args.sarif:
        print(json.dumps(build_sarif(reports), indent=2))
    elif args.json:
        payload = reports[0].to_dict() if len(reports) == 1 else [r.to_dict() for r in reports]
        print(json.dumps(payload, indent=2))
    elif len(reports) == 1:
        _print_audit(reports[0], args.no_color)
    elif reports:
        _print_batch_table(reports)

    if failures:
        return 1
    if _policy_failure(reports, args.min_score, args.fail_on):
        return 2
    return 0


def _cfi_command(args: argparse.Namespace) -> int:
    try:
        cfi = analyze_cfi(parse_elf(args.binary))
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(cfi.to_dict(), indent=2))
    else:
        print(f"=== Intel CET Machine-Code Coverage: {cfi.path} ===")
        print(f"  Architecture            : {cfi.arch}")
        print(f"  ENDBR Arch Supported    : {cfi.arch_supported}")
        print(f"  GNU Property Note       : {'present' if cfi.note_present else 'absent'}")
        print(f"  .note.gnu.property CET  : IBT={cfi.note_cet_ibt}, SHSTK={cfi.note_cet_shstk}")
        print(f"  Executable Bytes Scanned: {cfi.exec_bytes_scanned}")
        print(f"  Total ENDBR Landings    : {cfi.endbr_total_occurrences}")
        print(
            f"  Function Prologues      : {cfi.functions_with_endbr_prologue}/{cfi.defined_functions} "
            f"({cfi.prologue_coverage_pct}%)"
        )
        if cfi.missing_prologue_examples:
            print(f"  Missing ENDBR (sample)  : {', '.join(cfi.missing_prologue_examples)}")

    if args.fail_under is not None and cfi.prologue_coverage_pct < args.fail_under:
        return 2
    return 0


def _sections_command(args: argparse.Namespace) -> int:
    try:
        elf = parse_elf(args.binary)
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    if args.json:
        print(
            json.dumps(
                [
                    {
                        "index": idx,
                        "name": sec.name,
                        "type": sec.sh_type,
                        "flags": sec.perms,
                        "addr": sec.sh_addr,
                        "offset": sec.sh_offset,
                        "size": sec.sh_size,
                        "entsize": sec.sh_entsize,
                    }
                    for idx, sec in enumerate(elf.sections)
                ],
                indent=2,
            )
        )
        return 0

    print(f"{'Idx':>3}  {'Name':<24} {'Type':<18} {'Flg':<4} {'Address':<18} {'Offset':<10} {'Size':<10}")
    print("-" * 94)
    for idx, sec in enumerate(elf.sections):
        print(
            f"{idx:>3}  {sec.name:<24} {SHT_MAP_FALLBACK.get(sec.sh_type, str(sec.sh_type)):<18} "
            f"{sec.perms:<4} 0x{sec.sh_addr:016x} 0x{sec.sh_offset:08x} 0x{sec.sh_size:08x}"
        )
    if not elf.sections:
        print("(no section headers; use 'elfscout audit' for PT_DYNAMIC-recovered metadata)")
    return 0


def _symbols_command(args: argparse.Namespace) -> int:
    try:
        elf = parse_elf(args.binary)
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    needle = args.filter.lower()
    type_needle = args.type.upper()
    selected = []
    for sym in elf.symbols:
        if needle and needle not in sym.name.lower():
            continue
        if type_needle and type_needle not in (sym.type_name, sym.table.upper()):
            continue
        selected.append(sym)

    if args.json:
        print(
            json.dumps(
                [
                    {
                        "table": s.table,
                        "name": s.name,
                        "value": s.value,
                        "size": s.size,
                        "bind": s.bind_name,
                        "type": s.type_name,
                        "shndx": s.shndx,
                    }
                    for s in selected
                ],
                indent=2,
            )
        )
        return 0

    print(f"{'Table':<8} {'Bind':<10} {'Type':<10} {'Value':<18} {'Size':>6}  Name")
    print("-" * 80)
    for sym in selected:
        print(
            f"{sym.table:<8} {sym.bind_name:<10} {sym.type_name:<10} "
            f"0x{sym.value:016x} {sym.size:>6}  {sym.name}"
        )
    return 0


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    if args.cmd == "audit":
        return _audit_command(args)
    if args.cmd == "cfi":
        return _cfi_command(args)
    if args.cmd == "sections":
        return _sections_command(args)
    if args.cmd == "symbols":
        return _symbols_command(args)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
