# ORIGIN — internal/guss

- Source repo: KimTel-Core-BSF (github.com/itskimffs/KimTel-Core-BSF) by itskimffs, used with permission
- Source files: `internal/guss`
- Source commit: 2116635 (2026-12-23)
- Copied: 2026-12-24

## Changes against the source

- `Parse` reads the document element by element and writes each USS again with its namespaces, so that a document with a namespace prefix gives a valid `ussList`; the source copied the text.
- `lifeTime` must be positive and is bounded.
- More tests and a fuzz test.
