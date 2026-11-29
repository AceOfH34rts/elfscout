"""OASIS SARIF 2.1.0 report serializer for CI/CD code-scanning pipelines."""

from __future__ import annotations

from . import __version__
from .auditor import AuditReport

SARIF_RULES = [
    {
        "id": "ELF001",
        "name": "MissingFullRelro",
        "shortDescription": {"text": "Binary does not enable Full RELRO"},
    },
    {
        "id": "ELF002",
        "name": "MissingStackCanary",
        "shortDescription": {"text": "Stack smashing protector (__stack_chk_fail) not detected"},
    },
    {
        "id": "ELF003",
        "name": "ExecutableStack",
        "shortDescription": {"text": "PT_GNU_STACK marks stack segment executable"},
    },
    {
        "id": "ELF004",
        "name": "PositionDependentExecutable",
        "shortDescription": {"text": "Binary is linked at a fixed virtual base address (No PIE)"},
    },
    {
        "id": "ELF005",
        "name": "RwxSegmentPresent",
        "shortDescription": {"text": "Loadable segment simultaneously writable and executable (RWX)"},
    },
    {
        "id": "ELF006",
        "name": "UnboundedLibcImport",
        "shortDescription": {"text": "Binary imports bounds-unchecked C library string routines"},
    },
]


def build_sarif(reports: list[AuditReport]) -> dict:
    results: list[dict] = []

    for rep in reports:
        loc = [{"physicalLocation": {"artifactLocation": {"uri": rep.path}}}]

        if rep.relro != "Full":
            results.append(
                {
                    "ruleId": "ELF001",
                    "level": "error" if rep.relro == "None" else "warning",
                    "message": {"text": f"RELRO mode is '{rep.relro}' (expected 'Full')."},
                    "locations": loc,
                }
            )
        if not rep.canary:
            results.append(
                {
                    "ruleId": "ELF002",
                    "level": "warning",
                    "message": {"text": "No stack protector symbol (__stack_chk_fail) found."},
                    "locations": loc,
                }
            )
        if not rep.nx:
            results.append(
                {
                    "ruleId": "ELF003",
                    "level": "error",
                    "message": {"text": "Executable stack (PT_GNU_STACK PF_X) violates W^X."},
                    "locations": loc,
                }
            )
        if rep.pie not in ("Enabled", "DSO"):
            results.append(
                {
                    "ruleId": "ELF004",
                    "level": "warning",
                    "message": {"text": f"PIE disabled (fixed entry {rep.entry})."},
                    "locations": loc,
                }
            )
        if rep.rwx_segments > 0:
            results.append(
                {
                    "ruleId": "ELF005",
                    "level": "error",
                    "message": {"text": f"Found {rep.rwx_segments} RWX PT_LOAD segment(s)."},
                    "locations": loc,
                }
            )
        if rep.unchecked_apis:
            results.append(
                {
                    "ruleId": "ELF006",
                    "level": "note",
                    "message": {
                        "text": f"Unbounded libc symbol imports: {', '.join(rep.unchecked_apis)}."
                    },
                    "locations": loc,
                }
            )

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "elfscout",
                        "version": __version__,
                        "informationUri": "https://github.com/AceOfH34rts/elfscout",
                        "rules": SARIF_RULES,
                    }
                },
                "results": results,
            }
        ],
    }
