---
name: sap-trust-graph
description: Offline defensive SAP trust/RFC/gateway/ICF evidence graph from exports only. Use when asked who/what can reach SAP production, to audit trusted systems, RFC destinations, gateway reginfo/secinfo, anonymous ICF services, or S_RFC/S_ICF wildcards — without connecting to any SAP system.
---

# sap-trust-graph

Offline analyzer. **Never connects, probes, or exploits.** Exports in,
evidence out. Missing input ⇒ verdict INCOMPLETE, never SAFE.

## Run

```bash
npm install && npm run build
node dist/cli.js analyze <export-folder> --from D01
node dist/cli.js analyze <export-folder> --out reports --anonymise
node dist/cli.js graph <export-folder> --from user:NAME
node dist/cli.js diff <old> <new> --fail-on-new
node dist/cli.js rules
```

Exit codes: 0 CONTAINED · 1 CAUTION · 2 EXPOSED/INCOMPLETE/error.

## Inputs (one folder, CSV or JSON, flexible headers)

`systems` (sid, client, env DEV/QAS/PRD/SBX, host) · `rfcdes` (source_sid,
dest_name, target_sid, target_client, trusted, stored_user, user_type,
logon_security) · `trust` (trusting_sid, trusted_sid, client, valid) ·
`gateway` (sid, reginfo, secinfo raw lines — or `<SID>-reginfo.txt` /
`<SID>-secinfo.txt`) · `icf` (sid, service_path, active, anonymous,
auth_required) · `agr1251` (role, object, field, low, high) · `agr_users`
(user, role) · `usr02` (sid, user, type, locked, last_logon).

## Interpret

- Report the verdict first, then shortest dangerous paths to PRD, then
  critical findings with evidence chains. Never call INCOMPLETE safe.
- CONTAINED means no dangerous path *in the supplied exports* — say so.
- Use `--anonymise` before sharing reports externally.
- Accepted risk needs a baseline entry with owner + expiry; expired re-fires.
- Do not suggest live probing as a substitute; SAPMAP-style offensive testing
  requires separate authorisation.
