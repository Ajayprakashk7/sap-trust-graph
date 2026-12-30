# Input contract

One folder; each table as `<name>.csv` or `<name>.json` (array of objects, or
`{rows:[...]}`). CSV delimiters `,`, `;`, tab or `|` are auto-detected;
quoted fields, escaped quotes (`""`), CRLF and a UTF-8 BOM are handled.
Headers are case-insensitive and punctuation-insensitive, with aliases:

| File | Required columns (aliases) | Notes |
|---|---|---|
| `systems` | `sid` (system, system_id), `env` (environment, tier); optional `client` (mandt), `host` (hostname, server) | env: DEV/QAS/PRD/SBX (also DEVELOPMENT/QUALITY/PRODUCTION/SANDBOX) |
| `rfcdes` | `source_sid` (source, from_sid), `target_sid` (target, to_sid); optional `dest_name`, `target_client`, `trusted`, `stored_user`, `user_type`, `logon_security` (snc, security) | One row per destination per source system |
| `trust` | `trusting_sid`, `trusted_sid`; optional `client`, `valid` | Movement direction is trusted → trusting |
| `gateway` | `sid` + `reginfo`/`secinfo` raw lines, **or** txt files | See below |
| `icf` | `sid`, `service_path` (path, service); optional `active`, `anonymous`, `auth_required` | SICF export |
| `agr1251` | `role` (agr_name), `object`, `field`, `low` (von), `high` (bis) | Export effective values; composites are not expanded |
| `agr_users` | `user` (bname), `role`; optional `sid` | |
| `usr02` | `sid`, `user`; optional `type` (ustyp), `locked` (uflag), `last_logon` (trdat) | Dates: YYYY-MM-DD, YYYYMMDD, DD.MM.YYYY |

Booleans accept Y/YES/TRUE/1/X/ACTIVE. Dialog user type accepts DIALOG/A/01.
`usr02.locked` accepts Y or a non-zero UFLAG value.

## Gateway files

Either `gateway.csv` with raw lines per row:

```csv
sid,reginfo,secinfo
P01,"P TP=REGPROG HOST=app01 ACCESS=app01","P USER=BASIS HOST=app01"
```

or the files themselves, named `<SID>-reginfo.txt` / `<SID>-secinfo.txt` in the
export folder, or `gateway/<SID>/reginfo.txt`. A bare `reginfo.txt` is
attributed to system `UNKNOWN`. Deny (`D ...`) rules grant nothing and never
fire findings.

## Missing input

Any absent table ⇒ `TG000` UNKNOWN finding, verdict `INCOMPLETE`, exit 2.
There is no way to configure this away (`excludeRules: ["TG000"]` is rejected),
and a baseline cannot accept it. An incomplete landscape is never SAFE.
