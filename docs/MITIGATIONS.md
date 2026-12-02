# ELF Mitigation & SARIF Rule Reference

`elfscout` inspects binary headers, dynamic linker tags, GNU property notes, and executable segments directly from the ELF specification without external binutils dependencies.

## Section-Header Independence

Section headers are an optimisation, not a requirement. For `strip --strip-all`, `sstrip`, packed, or otherwise sectionless production images, `elfscout` reconstructs the same view from the program headers:

| Metadata | Section path | Sectionless fallback |
| :--- | :--- | :--- |
| Dynamic tags | `.dynamic` + linked `.dynstr` | `PT_DYNAMIC` entries |
| Dynamic strings | `.dynstr` via `sh_link` | `DT_STRTAB` + `DT_STRSZ` mapped through `PT_LOAD` |
| Dynamic symbol count | `SHT_DYNSYM` size / `sh_entsize` | `DT_HASH` (`nchain`) or `DT_GNU_HASH` bucket/chain walk |
| Symbols | `SHT_SYMTAB` / `SHT_DYNSYM` | `DT_SYMTAB` + `DT_SYMENT` |
| Relocations | `SHT_RELA` / `SHT_REL` | `DT_RELA`/`DT_RELASZ`, `DT_REL`/`DT_RELSZ`, `DT_JMPREL`/`DT_PLTRELSZ` |
| Textrel target | Section flags (`SHF_EXECINSTR`, `SHF_WRITE`) | `PT_LOAD` permissions (`PF_X`, `PF_W`) |

The mitigation verdicts (RELRO, canary, PIE, RPATH, textrel) therefore do not silently degrade to false negatives on stripped binaries.

## SARIF 2.1.0 Rule Identifiers

| Rule ID | Name | Default | Inspected ELF Structures |
| :--- | :--- | :--- | :--- |
| **`ELF001`** | `RelroNotFull` | warning | `PT_GNU_RELRO` segment presence + `DT_BIND_NOW` / `DT_FLAGS(DF_BIND_NOW)` / `DT_FLAGS_1(DF_1_NOW)` |
| **`ELF002`** | `MissingStackCanary` | warning | `.dynsym` / `.symtab` references to `__stack_chk_fail`, `__stack_chk_guard`, or `__intel_security_cookie` |
| **`ELF003`** | `ExecutableStack` | error | `PT_GNU_STACK` program header `PF_X` permission bit |
| **`ELF004`** | `PositionDependentExecutable` | warning | `e_type == ET_EXEC` vs. `ET_DYN` with `DF_1_PIE` / `PT_INTERP` |
| **`ELF005`** | `RwxSegmentPresent` | error | Any `PT_LOAD` segment carrying `(PF_W \| PF_X) == (PF_W \| PF_X)` |
| **`ELF006`** | `UnboundedLibcImport` | note | Imported references to `gets`, `strcpy`, `strcat`, `sprintf`, `vsprintf`, `scanf`, `wcscpy`, `realpath` |
| **`ELF007`** | `UnsafeLibrarySearchPath` | warning | Relative, empty, or privileged `$ORIGIN` `DT_RPATH` / `DT_RUNPATH` |
| **`ELF008`** | `TextRelocations` | error | `DT_TEXTREL` / `DT_FLAGS(DF_TEXTREL)` or relocations patching non-writable `PF_X` regions |
| **`ELF009`** | `MissingGnuStack` | warning | Absence of a `PT_GNU_STACK` header (stack executability unknown) |
| **`ELF010`** | `NonStandardLibrarySearchPath` | note | Absolute `DT_RPATH` / `DT_RUNPATH` outside standard trusted directories |
| **`ELF011`** | `PrivilegedBinary` | note | `setuid` / `setgid` mode bits (`AT_SECURE` execution) |
| **`ELF012`** | `SectionHeadersRemoved` | note | `e_shoff == 0` / no section table; metadata recovered from `PT_DYNAMIC` |
| **`ELF013`** | `MissingFortify` | note | No `__*_chk` imports (`-D_FORTIFY_SOURCE` not observed) |
| **`ELF014`** | `MissingCetProperty` | note | No `NT_GNU_PROPERTY_TYPE_0` note advertising `IBT`/`SHSTK` |

## Posture Score

The score is a weighted additive rubric totalling 100 points. Every earned component is reported in `score_breakdown`, so a score is always explainable.

| Component | Weight |
| :--- | ---: |
| Full RELRO | 20 |
| Partial RELRO | 10 |
| Stack canary | 15 |
| NX stack | 20 |
| PIE | 20 |
| DSO (shared object, no PIE bit) | 10 |
| `FORTIFY_SOURCE` | 10 |
| CET IBT | 5 |
| CET SHSTK | 5 |
| No RWX `PT_LOAD` | 5 |

## Intel CET `ENDBR64` Prologue Verification (`elfscout cfi`)

Linker flags (`-Wl,-z,ibt`) populate `GNU_PROPERTY_X86_FEATURE_1_AND` inside `.note.gnu.property`, which relies on every linked translation unit compiling indirect-branch targets with `-fcf-protection=branch`. `elfscout cfi` cross-checks `.note.gnu.property` claims against actual `f3 0f 1e fa` (`endbr64`) and `f3 0f 1e fb` (`endbr32`) opcodes at `STT_FUNC` / `STT_GNU_IFUNC` virtual entry addresses inside `PF_X` segments.

When the property note advertises IBT but coverage is below 100 %, the gap names the first symbols missing a landing pad. `--fail-under PCT` turns that into a CI gate.

## Exit Codes

| Code | Meaning |
| :--- | :--- |
| `0` | All binaries parsed, policy satisfied |
| `1` | One or more binaries could not be parsed |
| `2` | Policy gate failed (`--min-score`, `--fail-on`, `--fail-under`) |
