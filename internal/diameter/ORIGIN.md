# ORIGIN — internal/diameter

- Source repo: vectorcore-TAS (github.com/vectorcore-mobile/vectorcore-TAS), `internal/diameter`,
  which has it from vectorcore-IMS (see that repo's ORIGIN.md for the earlier changes)
- Source commit: 03d8fc2c58f44b970a12c76400b050c5afe8d173 (branch dev)
- Copied: 2026-12-24

Fixes made here that also apply to vectorcore-TAS or vectorcore-IMS should be sent back there,
and the other way round. List every change against the source commit below.

## Local changes

- Import paths `vectorcore-tas/…` → `vectorcore-bsf/…`.
- New file `result.go`: `ResultOf` and `VendorSpecific`, for Zh and Zn; `ResultOf` is the function of vectorcore-TAS `internal/sh/message.go`.
