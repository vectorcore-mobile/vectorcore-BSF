# ORIGIN — internal/bsf

- Source repo: KimTel-Core-BSF (github.com/itskimffs/KimTel-Core-BSF) by itskimffs, used with permission
- Source files: `internal/bsf` (Ub, sessions), `internal/zn`
- Source commit: 2116635 (2026-12-23)
- Copied: 2026-12-24

## Changes against the source

- Zn (`zn.go`) is in this package and written for `internal/diameter` in place of go-diameter.
- Zn: a NAF gets keys only for the names listed for its Origin-Host (TS 29.109 §5.2 step 2); the source checked the name alone. No NAF listed: nobody gets keys (the source: everybody).
- Ub: only the address ranges in the settings; limits per user, per address and in all (`limit.go`, new).
- Ub: an answer must have qop `auth-int`, the URI of the request, a cnonce and an nc, and the algorithm of the challenge if it names one.
- Ub: GET only; one Authorization header; a private identity must be `user@realm`; temporary identities (TMPI) are refused without asking the HSS.
- Lifetimes in whole seconds, so that Ub and Zn tell the same.
- Settings that can change while running; counters in place of Prometheus client metrics.
- `config.go` and `limit.go` are new.
- Tests written anew after the ones of the source, with fuzz tests.
