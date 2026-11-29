"""Command-line interface for elfscout."""

from __future__ import annotations

import argparse
import json
import sys

from .auditor import AuditReport, audit_binary
from .elf_parser import parse_elf


def _badge(ok: bool, yes: str = "Enabled", no: str = "Disabled", no_color: bool = False) -> str:
    if no_color:
        return yes if ok else no
    col = "\033[1;32m" if ok else "\033[1;31m"
    return f"{col}{yes if ok else no}\033[0m"


def _print_audit(rep: AuditReport, no_color: bool) -> None:
    c_hdr = "" if no_color else "\033[1;36m"
    c_yel = "" if no_color else "\033[1;33m"
    c_rst = "" if no_color else "\033[0m"

    print(f"{c_hdr}=== elfscout Binary Security Audit: {rep.path} ==={c_rst}")
    print(f"  Architecture : {rep.arch} ({rep.bits}-bit, {rep.elf_type})")
    print(f"  Entry Point  : {rep.entry}")
    print(f"  Interpreter  : {rep.interpreter or 'statically linked / none'}")
    print(f"  GNU Build-ID : {rep.build_id or 'none'}")
    print(f"  Symbols      : {'Stripped' if rep.stripped else 'Not Stripped'}")
    print()
    print(f"{c_hdr}--[ Compiler & Linker Mitigations ]--{c_rst}")
    relro_ok = rep.relro == "Full"
    relro_str = rep.relro if no_color else (
        f"\033[1;32m{rep.relro}\033[0m" if relro_ok
        else (f"\033[1;33m{rep.relro}\033[0m" if rep.relro == "Partial" else "\033[1;31mNone\033[0m")
    )
    print(f"  RELRO        : {relro_str}")
    print(f"  Stack Canary : {_badge(rep.canary, no_color=no_color)}")
    print(f"  NX (W^X)     : {_badge(rep.nx, no_color=no_color)}")
    print(f"  PIE          : {_badge(rep.pie in ('Enabled', 'DSO'), rep.pie, rep.pie, no_color=no_color)}")
    cet_parts = []
    if rep.cet_ibt:
        cet_parts.append("IBT")
    if rep.cet_shstk:
        cet_parts.append("SHSTK")
    print(f"  Intel CET    : {', '.join(cet_parts) if cet_parts else 'None'}")
    print(f"  RWX Segments : {rep.rwx_segments}")
    print(f"  FORTIFY      : {len(rep.fortified_symbols)} fortified *_chk symbol(s)")
    print(f"  Posture Score: {rep.score}/100")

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


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="elfscout",
        description="Zero-dependency ELF32/ELF64 binary security hardening auditor & inspector",
    )
    parser.add_argument("--no-color", action="store_true", help="Disable ANSI colors")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_audit = sub.add_parser("audit", help="Audit compiler mitigations and symbol surface")
    p_audit.add_argument("binary", help="Path to target ELF file")
    p_audit.add_argument("--json", action="store_true", help="Emit JSON report")
    p_audit.add_argument("--min-score", type=int, default=0, help="Fail with exit code 2 if score < N")

    p_sec = sub.add_parser("sections", help="List ELF sections and virtual addresses")
    p_sec.add_argument("binary", help="Path to target ELF file")

    p_sym = sub.add_parser("symbols", help="List symbol table entries")
    p_sym.add_argument("binary", help="Path to target ELF file")
    p_sym.add_argument("-f", "--filter", default="", help="Case-insensitive substring filter")

    args = parser.parse_args(argv)

    try:
        elf = parse_elf(args.binary)
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    if args.cmd == "audit":
        rep = audit_binary(elf)
        if args.json:
            print(json.dumps(rep.to_dict(), indent=2))
        else:
            _print_audit(rep, args.no_color)
        if rep.score < args.min_score:
            return 2
        return 0

    if args.cmd == "sections":
        print(f"{'Idx':>3}  {'Name':<24} {'Address':<18} {'Offset':<10} {'Size':<10}")
        print("-" * 70)
        for idx, sec in enumerate(elf.sections):
            print(f"{idx:>3}  {sec.name:<24} 0x{sec.sh_addr:016x} 0x{sec.sh_offset:08x} 0x{sec.sh_size:08x}")
        return 0

    if args.cmd == "symbols":
        needle = args.filter.lower()
        print(f"{'Table':<8} {'Value':<18} {'Size':>6}  {'Name'}")
        print("-" * 68)
        for sym in elf.symbols:
            if needle and needle not in sym.name.lower():
                continue
            print(f"{sym.table:<8} 0x{sym.value:016x} {sym.size:>6}  {sym.name}")
        return 0

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
