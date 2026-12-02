# elfscout

[![CI](https://github.com/AceOfH34rts/elfscout/actions/workflows/ci.yml/badge.svg)](https://github.com/AceOfH34rts/elfscout/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/AceOfH34rts/elfscout)](https://github.com/AceOfH34rts/elfscout/releases)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**`elfscout`** is a zero-dependency static ELF32/ELF64 binary hardening auditor, Intel CET machine-code prologue verifier, and OASIS SARIF 2.1.0 policy engine written in pure Python.

It decodes ELF headers, `PT_GNU_RELRO` / `PT_GNU_STACK` segments, dynamic linker tags, `.note.gnu.property` descriptors, symbol hashes, relocation tables, and `PF_X` executable segments directly through `struct` — no `readelf`, no `objdump`, no shell runtime.

The parser treats section headers as optional. On `strip --strip-all`, `sstrip`, packed, or otherwise sectionless images it rebuilds dynamic tags, symbols, and relocations from `PT_DYNAMIC`, `DT_HASH`/`DT_GNU_HASH`, and `DT_RELA`/`DT_REL`/`DT_JMPREL`, so canary, PIE, RPATH, and textrel verdicts survive stripping.

---

## Capabilities

- **Compiler & Linker Hardening Analysis:** `Full` vs. `Partial` RELRO, stack canaries, `NX`/`W^X`, `PIE`, `FORTIFY_SOURCE` (`__*_chk` coverage), `RWX` segments, `TEXTREL`, `GNU Build-ID`, and `DT_RPATH`/`DT_RUNPATH` hijacking risk with `AT_SECURE` awareness for setuid/setgid binaries.
- **Stripped & Sectionless Recovery:** Dynamic metadata is reconstructed from program headers when `e_shoff` is zero or `.symtab` is gone — no false "no canary / no PIE" on production images.
- **Machine-Code Intel CET Verification (`elfscout cfi`):** Cross-validates `.note.gnu.property` (`IBT`/`SHSTK`) against actual `endbr64` (`f3 0f 1e fa`) / `endbr32` (`f3 0f 1e fb`) landing pads at `STT_FUNC` and `STT_GNU_IFUNC` entry points, and names the symbols missing coverage.
- **Multi-Binary Posture Matrix:** Compare dozens of build artifacts or container binaries side by side, with error/warning counts per row.
- **CI/CD & GitHub Code Scanning:** `--json`, OASIS `--sarif` (rules `ELF001`–`ELF014` with stable `partialFingerprints`), plus `--min-score`, `--fail-on`, and `cfi --fail-under` gates with documented exit codes.
- **Structured Findings:** One `Issue` model feeds the text renderer, JSON, and SARIF, so severity cannot drift between formats.

---

## Installation

```bash
pip install -e .
```

## Usage

```bash
# Detailed mitigation & symbol-surface audit
elfscout audit /bin/ls

# Batch comparison table across multiple binaries
elfscout audit /bin/ls /bin/cat /usr/bin/env

# Fail the build if any binary scores below 85 or has an error-level finding
elfscout audit --min-score 85 ./build/service
elfscout audit --fail-on error ./build/service

# Emit SARIF 2.1.0 for GitHub code scanning
elfscout audit --sarif ./build/service > elfscout.sarif

# Verify machine-code Intel CET ENDBR64 prologue coverage
elfscout cfi ./build/service
elfscout cfi --fail-under 95 ./build/service

# Inspect sections and filter symbols
elfscout sections --json ./build/service
elfscout symbols ./build/service --filter malloc --type FUNC
```

### Batch Audit Example

```text
Binary                     Arch     RELRO    Canary  NX       PIE       CET         E/W   Score
--------------------------------------------------------------------------------------------------
hardened_bin               x86_64   Full     Yes     Yes      Enabled   IBT,SHSTK   0/0   100/100
legacy_bin                 x86_64   None     No      No       Disabled  None        2/1     0/100
```

### JSON Report Shape

```json
{
  "path": "./build/service",
  "score": 90,
  "score_breakdown": {"relro_full": 20, "canary": 15, "nx": 20, "pie": 20, "fortify": 10, "wx_clean": 5},
  "issues": [{"id": "ELF006", "severity": "warning", "message": "Imports bounds-unchecked libc routines: strcpy."}],
  "stripped": true,
  "has_section_headers": false,
  "text_relocations": 0
}
```

### Exit Codes

| Code | Meaning |
| :--- | :--- |
| `0` | All binaries parsed, policy satisfied |
| `1` | One or more binaries could not be parsed |
| `2` | Policy gate failed (`--min-score`, `--fail-on`, `--fail-under`) |

---

## Documentation

See [`docs/MITIGATIONS.md`](docs/MITIGATIONS.md) for the SARIF rule table, the sectionless recovery map, and the score rubric.

## License

MIT — see [LICENSE](LICENSE).
