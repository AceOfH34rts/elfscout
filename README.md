# elfscout

[![CI](https://github.com/AceOfH34rts/elfscout/actions/workflows/ci.yml/badge.svg)](https://github.com/AceOfH34rts/elfscout/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/AceOfH34rts/elfscout)](https://github.com/AceOfH34rts/elfscout/releases)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**`elfscout`** is a zero-dependency static ELF32/ELF64 binary hardening auditor, Intel CET machine-code prologue verifier, and OASIS SARIF 2.1.0 policy engine written in pure Python.

By parsing ELF headers, `PT_GNU_RELRO` / `PT_GNU_STACK` segments, `.dynamic` linker tags, `.note.gnu.property` descriptors, and `PF_X` executable segments directly via `struct`, `elfscout` runs portably across Linux, macOS, Windows, and CI containers without shelling out to `readelf` or `objdump`.

---

## Capabilities

- **Compiler & Linker Hardening Analysis:** Evaluates `Full` vs. `Partial` RELRO, Stack Canaries, `NX` (`W^X`), `PIE`, `FORTIFY_SOURCE` (`__*_chk` coverage), `RWX` segments, `GNU Build-ID`, and `DT_RPATH`/`DT_RUNPATH` hijacking risks.
- **Machine-Code Intel CET Verification (`elfscout cfi`):** Cross-validates `.note.gnu.property` (`IBT`/`SHSTK`) headers against actual `endbr64` (`f3 0f 1e fa`) / `endbr32` (`f3 0f 1e fb`) landing-pad opcodes at `STT_FUNC` entry points.
- **Multi-Binary Posture Matrix:** Compare dozens of build artifacts or container binaries side-by-side in a single invocation.
- **CI/CD & GitHub Code Scanning Integration:** Supports `--json`, OASIS `--sarif` (v2.1.0 rules `ELF001`–`ELF006`), and `--min-score` exit-code gating.

---

## Installation

```bash
pip install -e .
pytest -v
```

---

## Usage

```bash
# Detailed mitigation & symbol-surface audit
elfscout audit /bin/ls

# Batch comparison table across multiple binaries
elfscout audit /bin/ls /bin/cat /usr/bin/env

# Emit SARIF 2.1.0 report & enforce a minimum posture score of 85/100
elfscout audit --sarif --min-score 85 ./build/service > elfscout.sarif

# Verify machine-code Intel CET ENDBR64 function-prologue coverage
elfscout cfi ./build/service

# Inspect ELF sections and filter symbol tables
elfscout sections ./build/service
elfscout symbols ./build/service --filter malloc
```

### Batch Audit Example

```text
Binary                     Arch     RELRO    Canary  NX    PIE       CET         Score
--------------------------------------------------------------------------------------
hardened_bin               x86_64   Full     Yes     Yes   Enabled   IBT,SHSTK   95/100
legacy_bin                 x86_64   None     No      No    Disabled  None         0/100
```

---

## Documentation

See [`docs/MITIGATIONS.md`](docs/MITIGATIONS.md) for SARIF rule specifications and CET prologue verification internals.

## License

MIT — see [LICENSE](LICENSE).
