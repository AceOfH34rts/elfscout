"""Automated test suite for elfscout against GCC-compiled ELF binaries.

Covers the section-header path *and* the stripped/sectionless path: dynamic
tags, symbols and relocations must be recoverable from ``PT_DYNAMIC`` alone.
"""

from __future__ import annotations

import json
import shutil
import struct
import subprocess
from pathlib import Path

import pytest

from elfscout.auditor import audit_binary
from elfscout.cet_scan import analyze_cfi
from elfscout.cli import main as cli_main
from elfscout.elf_parser import parse_elf
from elfscout.sarif import SARIF_RULES

SAMPLE_C = r"""
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

__attribute__((noinline))
int helper_compute(int x) {
    return x * 2 + 1;
}

int main(int argc, char **argv) {
    char buf[64];
    void *p = malloc(32);
    if (argc > 1) {
        strcpy(buf, argv[1]);
        puts(buf);
    }
    free(p);
    return helper_compute(argc);
}
"""


@pytest.fixture(scope="module")
def compiled_binaries(tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, Path]:
    work = tmp_path_factory.mktemp("bins")
    src = work / "sample.c"
    src.write_text(SAMPLE_C, encoding="utf-8")

    hardened = work / "hardened_bin"
    legacy = work / "legacy_bin"

    subprocess.run(
        [
            "gcc",
            "-O2",
            "-D_FORTIFY_SOURCE=2",
            "-fPIE",
            "-pie",
            "-fstack-protector-all",
            "-Wl,-z,relro,-z,now,-z,ibt,-z,shstk",
            "-fcf-protection=full",
            str(src),
            "-o",
            str(hardened),
        ],
        check=True,
    )

    subprocess.run(
        [
            "gcc",
            "-O0",
            "-no-pie",
            "-fno-stack-protector",
            "-fcf-protection=none",
            "-z",
            "execstack",
            "-Wl,-z,norelro",
            str(src),
            "-o",
            str(legacy),
        ],
        check=True,
    )
    return hardened, legacy


def _make_sectionless(src: Path, dst: Path) -> Path:
    """Zero e_shoff/e_shnum/e_shstrndx in an ELF64 header to emulate sstrip."""
    raw = bytearray(src.read_bytes())
    assert raw[:4] == b"\x7fELF" and raw[4] == 2
    struct.pack_into("<Q", raw, 0x28, 0)  # e_shoff
    struct.pack_into("<H", raw, 0x3C, 0)  # e_shnum
    struct.pack_into("<H", raw, 0x3E, 0)  # e_shstrndx
    dst.write_bytes(raw)
    return dst


@pytest.fixture(scope="module")
def stripped_binary(
    compiled_binaries: tuple[Path, Path], tmp_path_factory: pytest.TempPathFactory
) -> Path:
    if shutil.which("strip") is None:
        pytest.skip("strip not available")
    src = compiled_binaries[0]
    out = tmp_path_factory.mktemp("strip") / "stripped_bin"
    shutil.copy2(src, out)
    subprocess.run(["strip", "--strip-all", str(out)], check=True)
    return out


@pytest.fixture(scope="module")
def sectionless_binary(
    compiled_binaries: tuple[Path, Path], tmp_path_factory: pytest.TempPathFactory
) -> Path:
    out = tmp_path_factory.mktemp("nosections") / "sectionless_bin"
    return _make_sectionless(compiled_binaries[0], out)


def test_hardened_binary_mitigations(compiled_binaries: tuple[Path, Path]) -> None:
    hardened, _ = compiled_binaries
    elf = parse_elf(hardened)
    rep = audit_binary(elf)

    assert elf.bits == 64
    assert elf.machine == "x86_64"
    assert elf.build_id is not None and len(elf.build_id) >= 16
    assert elf.has_section_headers is True
    assert rep.relro == "Full"
    assert rep.canary is True
    assert rep.nx is True
    assert rep.pie == "Enabled"
    assert rep.cet_ibt is True
    assert rep.cet_shstk is True
    assert rep.rwx_segments == 0
    assert rep.score >= 90


def test_legacy_binary_detection(compiled_binaries: tuple[Path, Path]) -> None:
    _, legacy = compiled_binaries
    elf = parse_elf(legacy)
    rep = audit_binary(elf)

    assert rep.relro == "None"
    assert rep.canary is False
    assert rep.nx is False
    assert rep.nx_state == "disabled"
    assert rep.pie == "Disabled"
    assert "strcpy" in rep.unchecked_apis
    assert "malloc" in rep.allocator_apis
    assert rep.score < 30
    assert rep.error_count >= 1


def test_cet_machine_code_prologue_verification(compiled_binaries: tuple[Path, Path]) -> None:
    hardened, legacy = compiled_binaries
    cfi_hard = analyze_cfi(parse_elf(hardened))
    cfi_leg = analyze_cfi(parse_elf(legacy))

    assert cfi_hard.arch_supported is True
    assert cfi_hard.note_present is True
    assert cfi_hard.note_cet_ibt is True
    assert cfi_hard.endbr_total_occurrences >= 2
    assert cfi_hard.functions_with_endbr_prologue >= 2
    assert cfi_hard.prologue_coverage_pct >= 30.0
    assert cfi_hard.functions_with_endbr_prologue > cfi_leg.functions_with_endbr_prologue


def test_stripped_binary_keeps_dynamic_verdicts(stripped_binary: Path) -> None:
    elf = parse_elf(stripped_binary)
    rep = audit_binary(elf)

    assert elf.stripped is True
    assert elf.has_section_headers is True
    assert len(elf.dynamic_symbols) > 0
    assert rep.relro == "Full"
    assert rep.canary is True
    assert rep.pie == "Enabled"
    assert "libc.so.6" in rep.needed_libs
    assert rep.plt_relocations > 0


def test_sectionless_binary_recovers_pt_dynamic(sectionless_binary: Path) -> None:
    elf = parse_elf(sectionless_binary)
    rep = audit_binary(elf)

    assert elf.has_section_headers is False
    assert elf.stripped is True
    # Symbols and relocations must survive without any section headers.
    assert len(elf.dynamic_symbols) > 0
    assert elf.relocations
    assert elf.plt_relocations > 0
    assert "libc.so.6" in elf.needed_libs
    # Mitigation verdicts must match the sectioned build.
    assert rep.relro == "Full"
    assert rep.canary is True
    assert rep.pie == "Enabled"
    assert rep.nx_state == "enabled"
    assert any(issue.id == "ELF012" for issue in rep.issues)


def test_sarif_and_batch_audit(
    compiled_binaries: tuple[Path, Path], capsys: pytest.CaptureFixture[str]
) -> None:
    hardened, legacy = compiled_binaries

    rc_sarif = cli_main(["audit", "--sarif", str(hardened), str(legacy)])
    sarif_doc = json.loads(capsys.readouterr().out)
    assert rc_sarif == 0
    assert sarif_doc["version"] == "2.1.0"
    results = sarif_doc["runs"][0]["results"]
    rule_ids = {item["ruleId"] for item in results}
    assert {"ELF001", "ELF002", "ELF003", "ELF004"}.issubset(rule_ids)
    known = {rule["id"] for rule in SARIF_RULES}
    assert rule_ids.issubset(known)
    for item in results:
        assert item["partialFingerprints"]["elfscout/v1"]
        assert sarif_doc["runs"][0]["tool"]["driver"]["rules"][item["ruleIndex"]]["id"] == item["ruleId"]

    rc_batch = cli_main(["--no-color", "audit", str(hardened), str(legacy)])
    table_out = capsys.readouterr().out
    assert rc_batch == 0
    assert "hardened_bin" in table_out and "legacy_bin" in table_out


def test_policy_gates(
    compiled_binaries: tuple[Path, Path], capsys: pytest.CaptureFixture[str]
) -> None:
    hardened, legacy = compiled_binaries

    assert cli_main(["--no-color", "audit", "--min-score", "100", str(hardened)]) == 0
    capsys.readouterr()
    assert cli_main(["--no-color", "audit", "--min-score", "100", str(legacy)]) == 2
    capsys.readouterr()
    assert cli_main(["--no-color", "audit", "--fail-on", "error", str(legacy)]) == 2
    capsys.readouterr()
    assert cli_main(["--no-color", "audit", "--fail-on", "error", str(hardened)]) == 0


def test_json_listings(compiled_binaries: tuple[Path, Path], capsys: pytest.CaptureFixture[str]) -> None:
    hardened, _ = compiled_binaries

    assert cli_main(["--no-color", "sections", "--json", str(hardened)]) == 0
    sections = json.loads(capsys.readouterr().out)
    assert any(sec["name"] == ".text" for sec in sections)

    assert cli_main(["--no-color", "symbols", "--json", "-t", "FUNC", str(hardened)]) == 0
    symbols = json.loads(capsys.readouterr().out)
    assert symbols and all(sym["type"] == "FUNC" for sym in symbols)

    assert cli_main(["--no-color", "cfi", "--json", str(hardened)]) == 0
    cfi = json.loads(capsys.readouterr().out)
    assert cfi["note_cet_ibt"] is True
    assert cfi["arch_supported"] is True


def test_cfi_coverage_gate(
    compiled_binaries: tuple[Path, Path], capsys: pytest.CaptureFixture[str]
) -> None:
    hardened, _ = compiled_binaries
    assert cli_main(["--no-color", "cfi", "--fail-under", "-1", str(hardened)]) == 0
    capsys.readouterr()
    assert cli_main(["--no-color", "cfi", "--fail-under", "101", str(hardened)]) == 2


def test_rejects_malformed_input(tmp_path: Path) -> None:
    not_elf = tmp_path / "not_elf.bin"
    not_elf.write_bytes(b"MZ\x90\x00" + b"\x00" * 64)
    with pytest.raises(ValueError, match="not a valid ELF"):
        parse_elf(not_elf)

    truncated = tmp_path / "truncated.elf"
    truncated.write_bytes(b"\x7fELF\x02\x01")
    with pytest.raises(ValueError, match="truncated"):
        parse_elf(truncated)

    missing = tmp_path / "does_not_exist"
    with pytest.raises(ValueError):
        parse_elf(missing)
