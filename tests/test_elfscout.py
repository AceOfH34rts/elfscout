"""Automated test suite for elfscout against real GCC-compiled ELF binaries."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest

from elfscout.auditor import audit_binary
from elfscout.cli import main as cli_main
from elfscout.elf_parser import parse_elf

SAMPLE_C = r"""
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(int argc, char **argv) {
    char buf[64];
    void *p = malloc(32);
    if (argc > 1) {
        strcpy(buf, argv[1]);
        puts(buf);
    }
    free(p);
    return 0;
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


def test_cli_json_and_policy_gate(
    compiled_binaries: tuple[Path, Path], capsys: pytest.CaptureFixture[str]
) -> None:
    hardened, legacy = compiled_binaries

    rc_ok = cli_main(["audit", "--json", "--min-score", "85", str(hardened)])
    out_ok = capsys.readouterr().out
    payload = json.loads(out_ok)
    assert rc_ok == 0
    assert payload["relro"] == "Full"

    rc_fail = cli_main(["--no-color", "audit", "--min-score", "50", str(legacy)])
    capsys.readouterr()
    assert rc_fail == 2
