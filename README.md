# elfscout

[![CI](https://github.com/AceOfH34rts/elfscout/actions/workflows/ci.yml/badge.svg)](https://github.com/AceOfH34rts/elfscout/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.10%2B-3776AB)
![Dependencies](https://img.shields.io/badge/dependencies-zero-brightgreen)
![License](https://img.shields.io/badge/license-MIT-green)

**`elfscout`** is a zero-dependency pure-Python ELF32/ELF64 binary parser, compiler hardening auditor, Intel CET (`IBT`/`SHSTK`) inspector, and CI security policy gate.

Unlike wrappers that shell out to `readelf` or `objdump`, `elfscout` parses ELF headers, program segments (`PT_GNU_RELRO`, `PT_GNU_STACK`, `PT_DYNAMIC`, `PT_NOTE`), `.note.gnu.property` hardware CFI descriptors, `.dynamic` tags, and symbol tables directly using Python's `struct` module—making it fast, portable across OSes, and easy to embed in triage scripts or CI pipelines.

---

## Capabilities

- **Mitigation Verification:** Evaluates `Full` vs `Partial` RELRO (`DT_BIND_NOW` / `DF_1_NOW`), Stack Canaries, `NX` (`PT_GNU_STACK`), `PIE` (`ET_DYN` + `DF_1_PIE`), `FORTIFY_SOURCE` (`__*_chk` symbols), and `W^X` (`RWX` `PT_LOAD` segments).
- **Hardware CFI Detection:** Decodes `.note.gnu.property` (`GNU_PROPERTY_X86_FEATURE_1_AND`) to verify Intel CET **Indirect Branch Tracking (`IBT`)** and **Shadow Stack (`SHSTK`)** flags.
- **Dynamic Loader Hygiene:** Extracts `GNU Build-ID` digests and flags relative or `$ORIGIN` `DT_RPATH` / `DT_RUNPATH` configurations.
- **Imported API Surface:** Highlights unbounded C string routines (`gets`, `strcpy`, `sprintf`), heap allocator symbols, and execution/sandboxing primitives (`seccomp`, `prctl`, `mprotect`).
- **CI Policy Gating:** `--json` output + `--min-score <0-100>` exit-code gating for automated build verification.

---

## Quick Start

```bash
pip install -e .
pytest -v
```

### CLI Usage

```bash
# Full security posture report
elfscout audit /bin/ls

# JSON report with CI minimum posture threshold
elfscout audit --json --min-score 85 ./build/app

# Inspect ELF sections and virtual addresses
elfscout sections ./build/app

# Filter symbol tables (.dynsym & .symtab)
elfscout symbols ./build/app --filter malloc
```

### Sample Output

```text
=== elfscout Binary Security Audit: ./hardened_bin ===
  Architecture : x86_64 (64-bit, DYN)
  Entry Point  : 0x1080
  Interpreter  : /lib64/ld-linux-x86-64.so.2
  GNU Build-ID : 9c81f2a47e0d33b19a11e4028f7c6b12904a5d11
  Symbols      : Not Stripped

--[ Compiler & Linker Mitigations ]--
  RELRO        : Full
  Stack Canary : Enabled
  NX (W^X)     : Enabled
  PIE          : Enabled
  Intel CET    : IBT, SHSTK
  RWX Segments : 0
  FORTIFY      : 1 fortified *_chk symbol(s)
  Posture Score: 95/100
```

## License

MIT — see [LICENSE](LICENSE).
