# ORIGIN — internal/zh

- Source repo: KimTel-Core-BSF (github.com/itskimffs/KimTel-Core-BSF) by itskimffs, used with permission
- Source files: `internal/zh`
- Source commit: 2116635 (2026-12-23)
- Copied: 2026-12-24

## Changes against the source

- Written for `internal/diameter` (from vectorcore-TAS) in place of go-diameter; the Zh dictionary is not needed, so it was not copied.
- An unknown user is 5401 (TS 29.109 §6.2.2.1); the source took 5001.
- SIP-Auth-Data-Item is sent only after a synchronization failure (TS 29.109 §4.2 step 1); the source always sent it.
- The scheme and the user of the answer are checked (TS 29.109 §4.2 steps 3 and 4), and the length of XRES.
- New tests and a fuzz test.
