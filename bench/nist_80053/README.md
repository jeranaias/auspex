# NIST 800-53 Rev 5 control mapping

Structured (YAML) companion to `docs/NIST-800-53-MAPPING.md`.

```sh
auspex-bench coverage nist_80053 > docs/coverage-nist-80053.md
```

Covers the AC / AU / SC / SI families auspex's substrate
addresses. A full-organization ATO package needs the rest of
the families (CA, CM, CP, IA, etc.) which are deployment-
specific and live in the operator's own SSP (System Security
Plan).
