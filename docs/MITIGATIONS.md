# ELF Mitigation & SARIF Rule Reference

`elfscout` inspects binary headers, dynamic linker tags, GNU property notes, and executable segments directly from the ELF specification without external binutils dependencies.

## SARIF 2.1.0 Rule Identifiers

| Rule ID | Name | Inspected ELF Structures |
| :--- | :--- | :--- |
| **`ELF001`** | `MissingFullRelro` | `PT_GNU_RELRO` segment presence + `DT_BIND_NOW` / `DT_FLAGS(DF_BIND_NOW)` / `DT_FLAGS_1(DF_1_NOW)` |
| **`ELF002`** | `MissingStackCanary` | `.dynsym` / `.symtab` references to `__stack_chk_fail`, `__stack_chk_guard`, or `__intel_security_cookie` |
| **`ELF003`** | `ExecutableStack` | `PT_GNU_STACK` program header `PF_X` permission bit |
| **`ELF004`** | `PositionDependentExecutable` | `e_type == ET_EXEC` vs. `ET_DYN` with `DF_1_PIE` / `PT_INTERP` |
| **`ELF005`** | `RwxSegmentPresent` | Any `PT_LOAD` segment carrying `(PF_W \| PF_X) == (PF_W \| PF_X)` |
| **`ELF006`** | `UnboundedLibcImport` | Imported symbol references to `gets`, `strcpy`, `strcat`, `sprintf`, `vsprintf`, `scanf` |

## Intel CET `ENDBR64` Prologue Verification (`elfscout cfi`)

Linker flags (`-Wl,-z,ibt`) populate `GNU_PROPERTY_X86_FEATURE_1_AND` inside `.note.gnu.property`, which relies on every linked translation unit compiling indirect-branch targets with `-fcf-protection=branch`. `elfscout cfi` cross-checks `.note.gnu.property` claims against actual `f3 0f 1e fa` (`endbr64`) and `f3 0f 1e fb` (`endbr32`) opcodes at `STT_FUNC` virtual entry addresses inside `PF_X` segments.
