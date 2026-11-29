"""Automated test suite for elfscout v0.3.0 against GCC-compiled ELF binaries."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest

from elfscout.auditor import audit_binary
from elfscout.cet_scan import analyze_cfi
from elfscout.cli import main as cli_main
from elfscout.elf_parser import parse_elf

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


def test_hardened_binary_mitigations(compiled_binaries: tuple[Path, Path]) -> None:
    hardened, _ = compiled_binaries
    elf = parse_elf(hardened)
    rep = audit_binary(elf)

    assert elf.bits == 64
    assert elf.machine == "x86_64"
    assert elf.build_id is not None and len(elf.build_id) >= 16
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
    assert rep.pie == "Disabled"
    assert "strcpy" in rep.unchecked_apis
    assert "malloc" in rep.allocator_apis
    assert rep.score < 30


def test_cet_machine_code_prologue_verification(compiled_binaries: tuple[Path, Path]) -> None:
    hardened, legacy = compiled_binaries
    cfi_hard = analyze_cfi(parse_elf(hardened))
    cfi_leg = analyze_cfi(parse_elf(legacy))

    assert cfi_hard.note_cet_ibt is True
    assert cfi_hard.endbr_total_occurrences >= 2
    assert cfi_hard.functions_with_endbr_prologue >= 2
    assert cfi_hard.prologue_coverage_pct >= 30.0
    assert cfi_hard.functions_with_endbr_prologue > cfi_leg.functions_with_endbr_prologue


def test_sarif_and_batch_audit(
    compiled_binaries: tuple[Path, Path], capsys: pytest.CaptureFixture[str]
) -> None:
    hardened, legacy = compiled_binaries

    rc_sarif = cli_main(["audit", "--sarif", str(hardened), str(legacy)])
    sarif_doc = json.loads(capsys.readouterr().out)
    assert rc_sarif == 0
    assert sarif_doc["version"] == "2.1.0"
    rule_ids = {item["ruleId"] for item in sarif_doc["runs"][0]["results"]}
    assert {"ELF001", "ELF002", "ELF003", "ELF004"}.issubset(rule_ids)

    rc_batch = cli_main(["--no-color", "audit", str(hardened), str(legacy)])
    table_out = capsys.readouterr().out
    assert rc_batch == 0
    assert "hardened_bin" in table_out and "legacy_bin" in table_out
