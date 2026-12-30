# Threat model & differentiation

## What this tool is

An **offline, defensive evidence graph**. It reads exports a BASIS/security
team already produces (SM59/RFCDES, SMT1, gateway reginfo/secinfo, SICF,
AGR_1251/AGR_USERS, USR02) and answers: *which systems, users and external
entry points can reach production, through which trust hops, on what evidence?*

## What it deliberately is not

- **Not SAPMAP.** OWASP's SAPMAP is an active offensive tool: network
  discovery and exploitation of SAP services. It needs a reachable target and
  explicit authorisation. sap-trust-graph never opens a socket — no discovery,
  no probing, no exploitation, no credentials. The two answer different
  questions and can be used together under an authorised programme.
- **Not a commercial scanner.** Suites with agents/connectors give continuous,
  broader coverage (patching, config baselines, ticketing). This tool is a
  free, deterministic, diffable snapshot check that runs in CI and in
  air-gapped/change-frozen landscapes where connecting a scanner is not an
  option. It claims no equivalence.

## Trust assumptions

Exports are taken at face value; SHA-256 hashes in every report bind findings
to the exact input bytes. `CONTAINED` means no dangerous path exists *in the
supplied exports*. Missing exports force `INCOMPLETE`, never `SAFE`.
Anonymised reports replace identifiers with stable salted hashes; keep the
salt private if pseudonym reversal via dictionary attack is a concern.
