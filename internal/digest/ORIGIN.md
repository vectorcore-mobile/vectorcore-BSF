# ORIGIN — internal/digest

- Source repo: KimTel-Core-BSF (github.com/itskimffs/KimTel-Core-BSF) by itskimffs, used with permission
- Source files: `internal/digest`
- Source commit: 2116635 (2026-12-23)
- Copied: 2026-12-24

## Changes against the source

- `Parse` refuses malformed headers and a parameter given twice; the source read what it could.
- `Response` has no form without qop, which Ub does not allow.
- More tests and a fuzz test.
