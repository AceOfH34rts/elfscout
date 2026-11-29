# elfscout [![ci](https://github.com/AceOfH34rts/elfscout/actions/workflows/ci.yml/badge.svg)](https://github.com/AceOfH34rts/elfscout/actions/workflows/ci.yml)

Zero-dependency ELF32/ELF64 parser and `checksec`-style mitigation inspector written in pure Python (`struct`). Parses `RELRO`, stack canaries, `NX`, `PIE`, `FORTIFY_SOURCE`, Intel CET (`IBT`/`SHSTK` via `.note.gnu.property`), `RPATH`/`RUNPATH`, `GNU Build-ID`, and imported libc symbols without shelling out to `readelf`.

## install

```bash
pip install -e .
pytest
```

## usage

```bash
elfscout audit /bin/ls
elfscout audit --json --min-score 85 ./chall
elfscout sections ./chall
elfscout symbols ./chall -f malloc
```

```text
=== elfscout Binary Security Audit: /bin/ls ===
  Architecture : x86_64 (64-bit, DYN)
  Entry Point  : 0x6a60
  GNU Build-ID : cfffcdd57bea0d21063e18b66ced151bd382d474

--[ Compiler & Linker Mitigations ]--
  RELRO        : Full
  Stack Canary : Enabled
  NX (W^X)     : Enabled
  PIE          : Enabled
  FORTIFY      : 9 fortified *_chk symbol(s)
  Posture Score: 95/100
```

## license

MIT
