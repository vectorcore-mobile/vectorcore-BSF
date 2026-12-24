# vectorcore-bsf

> [!WARNING]
> **Early.** Built and tested against stand-ins (2026-12-24); no login with a real phone and
> HSS yet.

The Bootstrapping Server Function (BSF, 3GPP TS 33.220) of VectorCore, written in Go. It logs
phones in with their SIM and gives application servers a key for each phone, so that they know
who is asking. Its first use is XCAP: the phones' own call settings in
[vectorcore-TAS](https://github.com/vectorcore-mobile/vectorcore-TAS). Any server and any HSS
that follow the standard can use it.

## Credits

The bootstrapping code is derived from
**[KimTel-Core-BSF](https://github.com/itskimffs/KimTel-Core-BSF) by
[itskimffs](https://github.com/itskimffs)**, used with permission: Ub, Zh, Zn, the key
derivation, HTTP Digest AKA and the user security settings, and what was learned from real
phones. Thank you. The files say so at the top, and each package's `ORIGIN.md` lists what was
changed. See [NOTICE](NOTICE).

## How it works

```
phone ──Ub (HTTP, port 80)──▶ BSF ──Zh (Diameter)──▶ DRA ──▶ HSS
TAS or another server (NAF) ──Zn (Diameter)──▶ DRA ──▶ BSF
```

1. The phone asks a server for something and gets a 401 that tells it to log in at the BSF.
2. It asks the BSF, with its private identity. The BSF gets a login vector from the HSS and
   sends a challenge that only the SIM can answer.
3. The phone answers. The BSF checks it, keeps the key and gives the phone a name for the login
   (B-TID).
4. The phone asks the server again, with the B-TID and a key made for that server alone.
5. The server gets the same key from the BSF over Zn and checks the request with it.

Sessions are in memory. After a restart the phones log in again by themselves.

## What it needs

- **An address of its own on port 80** that the phones reach from every APN they may use.
- **DNS** for the names the phones make from their SIM (TS 23.003 §16.2), both to this address:
  `bsf.mnc<MNC>.mcc<MCC>.pub.3gppnetwork.org` and `bsf.ims.mnc<MNC>.mcc<MCC>.pub.3gppnetwork.org`.
- **The DRA:** a peer for the BSF (`diameter.local_fqdn`), a route for Zh (application 16777221)
  to the HSS and one for Zn (16777220) to the BSF.
- **The HSS:** Zh, with re-synchronisation, and user security settings (GUSS) if servers are to
  learn the user's public identities.

## Configuration

`config/bsf.example.yaml` explains every setting. `ub.names`, `ub.allowed_sources`, `zn.nafs`
and `diameter` must be changed. `zn.nafs` names the servers that get keys, and for which of
their names; nobody else gets any.

## Run

```
make build
bin/bsf -c /opt/vectorcore/etc/bsf.yaml -d    # -d logs to the console too
```

Port 80 needs root or `CAP_NET_BIND_SERVICE`. The API is at `api.listen`: `/api/v1/status`,
`/api/v1/logs`, `/api/v1/settings`, `/api/v1/health` and `/metrics`. It has no login, so keep it
on a management address.

| Log line | Meaning |
|---|---|
| `ub: challenge` | A phone asked to log in and got a challenge (`resync=true`: after it found the sequence number out of range) |
| `ub: bootstrapped` | The phone is logged in |
| `ub: refused` | Not let in; `why` says why |
| `ub: no vector from the HSS` | The HSS or the DRA did not answer, or refused |
| `zn: key given` | A server got its key |
| `zn: this server may not have keys for this name` | Its `origin_host` or the name is not in `zn.nafs` |

## Not done

- Temporary identities (TMPI, TS 33.220 Annex B.4): the BSF does not say that it supports them, so
  phones send their private identity.
- GBA with keys in the SIM (GBA_U), GBA push, 2G GBA, GBA_Digest.
- HTTPS on Ub, NAF groups, Zn over web services, the GUSS timestamp.
- A web UI, and a login for the API.

## Development

Needs Go 1.26. `make test` runs gofmt, vet and the tests; `make fuzz` the fuzz tests. Behaviour
follows 3GPP Release 17; the versions are in [docs/specs.md](docs/specs.md).

## Licence

Apache License 2.0, see [LICENSE](LICENSE). The code derived from KimTel-Core-BSF is used with its
author's permission, see [NOTICE](NOTICE).
