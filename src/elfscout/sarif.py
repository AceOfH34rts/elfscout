"""OASIS SARIF 2.1.0 report serializer for CI/CD code-scanning pipelines.

Results are generated directly from the structured :class:`Issue` objects the
auditor emits, so severity and message text can never drift between the text
renderer, ``--json`` and ``--sarif``. Each rule carries a stable
``partialFingerprints`` key so GitHub code scanning can track a finding across
commits even if the binary path changes.
"""

from __future__ import annotations

from . import __version__
from .auditor import AuditReport

_TOOL_URI = "https://github.com/AceOfH34rts/elfscout"

SARIF_RULES = [
    {
        "id": "ELF001",
        "name": "RelroNotFull",
        "shortDescription": {"text": "Binary does not enable Full RELRO"},
        "fullDescription": {
            "text": "The Global Offset Table is not remapped read-only after relocation. "
            "Partial RELRO leaves .got.plt writable; no RELRO leaves both writable."
        },
        "defaultConfiguration": {"level": "warning"},
        "helpUri": f"{_TOOL_URI}#elf001",
        "properties": {"tags": ["security", "hardening", "relro"]},
    },
    {
        "id": "ELF002",
        "name": "MissingStackCanary",
        "shortDescription": {"text": "Stack smashing protector (__stack_chk_fail) not detected"},
        "fullDescription": {
            "text": "No reference to __stack_chk_fail/__stack_chk_guard was found, so stack "
            "buffer overflows are not instrumented with a canary."
        },
        "defaultConfiguration": {"level": "warning"},
        "helpUri": f"{_TOOL_URI}#elf002",
        "properties": {"tags": ["security", "hardening", "stack"]},
    },
    {
        "id": "ELF003",
        "name": "ExecutableStack",
        "shortDescription": {"text": "PT_GNU_STACK marks the stack executable"},
        "fullDescription": {
            "text": "The stack is mapped with PROT_EXEC, allowing injected shellcode on the "
            "stack to run."
        },
        "defaultConfiguration": {"level": "error"},
        "helpUri": f"{_TOOL_URI}#elf003",
        "properties": {"tags": ["security", "hardening", "nx"]},
    },
    {
        "id": "ELF004",
        "name": "PositionDependentExecutable",
        "shortDescription": {"text": "Binary is linked at a fixed virtual base address (No PIE)"},
        "fullDescription": {
            "text": "ET_EXEC binaries load at a fixed address, removing ASLR entropy from the "
            "main image and making ROP gadgets predictable."
        },
        "defaultConfiguration": {"level": "warning"},
        "helpUri": f"{_TOOL_URI}#elf004",
        "properties": {"tags": ["security", "hardening", "aslr"]},
    },
    {
        "id": "ELF005",
        "name": "RwxSegmentPresent",
        "shortDescription": {"text": "Loadable segment simultaneously writable and executable (RWX)"},
        "fullDescription": {
            "text": "A PT_LOAD segment carries both PF_W and PF_X, violating W^X and allowing "
            "self-modifying or injected code."
        },
        "defaultConfiguration": {"level": "error"},
        "helpUri": f"{_TOOL_URI}#elf005",
        "properties": {"tags": ["security", "hardening", "wx"]},
    },
    {
        "id": "ELF006",
        "name": "UnboundedLibcImport",
        "shortDescription": {"text": "Binary imports bounds-unchecked C library routines"},
        "fullDescription": {
            "text": "Functions such as strcpy/gets/sprintf perform no destination bounds checks "
            "and are a primary source of memory corruption."
        },
        "defaultConfiguration": {"level": "note"},
        "helpUri": f"{_TOOL_URI}#elf006",
        "properties": {"tags": ["security", "memory-safety"]},
    },
    {
        "id": "ELF007",
        "name": "UnsafeLibrarySearchPath",
        "shortDescription": {"text": "RPATH/RUNPATH permits untrusted library resolution"},
        "fullDescription": {
            "text": "A relative, empty or $ORIGIN-based search path can load an attacker-owned "
            "shared object, especially on setuid binaries."
        },
        "defaultConfiguration": {"level": "warning"},
        "helpUri": f"{_TOOL_URI}#elf007",
        "properties": {"tags": ["security", "loader"]},
    },
    {
        "id": "ELF008",
        "name": "TextRelocations",
        "shortDescription": {"text": "Relocations patch non-writable executable memory (TEXTREL)"},
        "fullDescription": {
            "text": "TEXTREL forces the loader to map text writable during relocation, "
            "defeating W^X and RELRO for that segment."
        },
        "defaultConfiguration": {"level": "error"},
        "helpUri": f"{_TOOL_URI}#elf008",
        "properties": {"tags": ["security", "hardening", "relro"]},
    },
    {
        "id": "ELF009",
        "name": "MissingGnuStack",
        "shortDescription": {"text": "No PT_GNU_STACK header; stack executability is loader-dependent"},
        "fullDescription": {
            "text": "Without PT_GNU_STACK the loader fallback may map an executable stack, so "
            "the binary cannot be certified non-executable."
        },
        "defaultConfiguration": {"level": "warning"},
        "helpUri": f"{_TOOL_URI}#elf009",
        "properties": {"tags": ["security", "hardening", "nx"]},
    },
    {
        "id": "ELF010",
        "name": "NonStandardLibrarySearchPath",
        "shortDescription": {"text": "RPATH/RUNPATH points at a non-standard search path"},
        "fullDescription": {
            "text": "An informational path-hygiene finding: verify that the referenced directory "
            "is root-owned and not world-writable."
        },
        "defaultConfiguration": {"level": "note"},
        "helpUri": f"{_TOOL_URI}#elf010",
        "properties": {"tags": ["security", "loader"]},
    },
    {
        "id": "ELF011",
        "name": "PrivilegedBinary",
        "shortDescription": {"text": "Binary is setuid/setgid and runs under AT_SECURE"},
        "fullDescription": {
            "text": "Privileged binaries execute with a sanitized environment and are higher-value "
            "targets; audit imports, search paths and file permissions accordingly."
        },
        "defaultConfiguration": {"level": "note"},
        "helpUri": f"{_TOOL_URI}#elf011",
        "properties": {"tags": ["security", "privilege"]},
    },
    {
        "id": "ELF012",
        "name": "SectionHeadersRemoved",
        "shortDescription": {"text": "Section headers removed; dynamic metadata recovered from PT_DYNAMIC"},
        "fullDescription": {
            "text": "The binary has no section header table. elfscout recovered dynamic tags, "
            "symbols and relocations from the program headers and hash tables."
        },
        "defaultConfiguration": {"level": "note"},
        "helpUri": f"{_TOOL_URI}#elf012",
        "properties": {"tags": ["forensics", "stripped"]},
    },
    {
        "id": "ELF013",
        "name": "MissingFortify",
        "shortDescription": {"text": "No FORTIFY_SOURCE *_chk imports detected"},
        "fullDescription": {
            "text": "The binary does not import any __*_chk wrappers, suggesting it was built "
            "without -D_FORTIFY_SOURCE=2 (or is statically linked)."
        },
        "defaultConfiguration": {"level": "note"},
        "helpUri": f"{_TOOL_URI}#elf013",
        "properties": {"tags": ["security", "hardening", "fortify"]},
    },
    {
        "id": "ELF014",
        "name": "MissingCetProperty",
        "shortDescription": {"text": "No Intel CET IBT/SHSTK advertised in the GNU property note"},
        "fullDescription": {
            "text": "The binary does not advertise IBT or SHSTK support, so forward-edge and "
            "shadow-stack enforcement will not be enabled by the loader."
        },
        "defaultConfiguration": {"level": "note"},
        "helpUri": f"{_TOOL_URI}#elf014",
        "properties": {"tags": ["security", "hardening", "cet"]},
    },
]

_RULE_INDEX = {rule["id"]: idx for idx, rule in enumerate(SARIF_RULES)}


def _fingerprint(report: AuditReport, issue_id: str) -> str:
    """Stable per-(binary, rule) fingerprint independent of the file path."""
    return f"{report.sha256[:16]}:{issue_id}"


def build_sarif(reports: list[AuditReport]) -> dict:
    results: list[dict] = []

    for rep in reports:
        location = [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": rep.path, "uriBaseId": "%SRCROOT%"}
                }
            }
        ]

        for issue in rep.issues:
            rule_index = _RULE_INDEX.get(issue.id)
            result = {
                "ruleId": issue.id,
                "level": issue.severity,
                "message": {"text": issue.message},
                "locations": location,
                "partialFingerprints": {
                    "elfscout/v1": _fingerprint(rep, issue.id),
                },
                "properties": {"score": rep.score},
            }
            if rule_index is not None:
                result["ruleIndex"] = rule_index
            results.append(result)

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "elfscout",
                        "version": __version__,
                        "informationUri": _TOOL_URI,
                        "rules": SARIF_RULES,
                    }
                },
                "automationDetails": {"id": "elfscout/hardening-audit"},
                "invocations": [{"executionSuccessful": True}],
                "results": results,
                "properties": {
                    "binariesScanned": len(reports),
                    "totalFindings": len(results),
                },
            }
        ],
    }
