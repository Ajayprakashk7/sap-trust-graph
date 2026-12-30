# sap-trust-graph evidence report

**Verdict: EXPOSED**

Generated 2026-12-30T05:34:34.013Z · reference date 2026-12-30 · tool v1.0.0 · anonymised (stable salted hashes)

Offline defensive analysis of exports only. This tool never connects to, probes, or exploits any SAP system.

## Summary

| Metric | Value |
|---|---|
| Systems | 4 |
| Graph nodes / edges | 25 / 36 |
| Active findings | 22 (critical 12, high 9, medium 1, low 0, unknown 0) |
| Accepted (baseline, unexpired) | 0 |
| Dangerous paths to PRD | 4 |

## Systems

| SID | Client | Env | Host |
|---|---|---|---|
| SYS-7d6c24a882 | 100 | DEV | HOST-897814fa95 |
| SYS-5ac1eeea27 | 100 | QAS | HOST-d5bbc6f488 |
| SYS-31e02fbdc6 | 100 | PRD | HOST-04387864e1 |
| SYS-1126ec7965 | 100 | SBX | HOST-fd599ace85 |

## Shortest dangerous paths to PRD

- external:INTERNET → system:SYS-31e02fbdc6 (1 hop(s); gateway-register)
- system:SYS-5ac1eeea27 → system:SYS-31e02fbdc6 (1 hop(s); stored-logon-rfc)
- system:SYS-1126ec7965 → system:SYS-31e02fbdc6 (1 hop(s); stored-logon-rfc)
- system:SYS-7d6c24a882 → system:SYS-5ac1eeea27 → system:SYS-31e02fbdc6 (2 hop(s); stored-logon-rfc, stored-logon-rfc)

## Findings

| Rule | Severity | Subject | Title |
|---|---|---|---|
| TG001 | critical | SYS-7d6c24a882->SYS-31e02fbdc6 | PRD reachable from DEV/SBX via trust or stored logon |
| TG001 | critical | SYS-1126ec7965->SYS-31e02fbdc6 | PRD reachable from DEV/SBX via trust or stored logon |
| TG002 | critical | SYS-7d6c24a882->SYS-31e02fbdc6 | Transitive trust chain into PRD |
| TG005 | critical | SYS-31e02fbdc6 | Gateway reginfo allows any program (TP=*) |
| TG006 | critical | SYS-31e02fbdc6 | Gateway reginfo allows any host/access (HOST=* or ACCESS=*) |
| TG007 | critical | SYS-31e02fbdc6 | Gateway secinfo allows any user (USER=*) |
| TG008 | critical | SYS-31e02fbdc6 | Gateway secinfo allows any host (HOST=*) |
| TG009 | critical | SYS-31e02fbdc6:SVC-75a45dbf40 | Anonymous active ICF service on PRD |
| TG011 | critical | DEST-e88b5eecad | Stored dialog user in RFC destination to PRD |
| TG011 | critical | DEST-d9288288f0 | Stored dialog user in RFC destination to PRD |
| TG012 | critical | DEST-e88b5eecad | Trusted RFC without logon security / SNC |
| TG013 | critical | SYS-7d6c24a882:USER-de692e4af1 | Dormant user holds wildcard S_RFC |
| TG003 | high | ROLE-d7c3a26ef3 | Wildcard S_RFC grant |
| TG004 | high | USER-ae053ef9a4:ROLE-a5fe8fd1d9:SYS-7d6c24a882 | S_RFC grant held on a path toward PRD |
| TG005 | high | SYS-7d6c24a882 | Gateway reginfo allows any program (TP=*) |
| TG006 | high | SYS-7d6c24a882 | Gateway reginfo allows any host/access (HOST=* or ACCESS=*) |
| TG010 | high | SYS-31e02fbdc6:SVC-75a45dbf40 | Active ICF service without authentication |
| TG012 | high | DEST-e26175b35f | Trusted RFC without logon security / SNC |
| TG014 | high | DEST-699a9cfb2e:SYS-8b47dae1ec | RFC/trust target is an external or unknown system |
| TG015 | high | SYS-5ac1eeea27->SYS-31e02fbdc6 | Trust valid for all clients (*) |
| TG016 | high | ROLE-b1c24d934d | Wildcard S_ICF grant |
| TG010 | medium | SYS-7d6c24a882:SVC-456fe393dc | Active ICF service without authentication |

#### TG001 · CRITICAL · PRD reachable from DEV/SBX via trust or stored logon

- Subject: `SYS-7d6c24a882->SYS-31e02fbdc6` · fingerprint `8f68db5746ec12eb`
- Evidence: `SYS-7d6c24a882 (DEV) reaches SYS-31e02fbdc6 (PRD) via trusted/stored-logon RFC`
- Evidence chain: system:SYS-7d6c24a882 -> system:SYS-5ac1eeea27 -> system:SYS-31e02fbdc6
- Remediation: Remove trusted/stored-logon RFC from DEV/SBX toward PRD. Use a dedicated communication user with SNC, or route via QAS with change control.

#### TG001 · CRITICAL · PRD reachable from DEV/SBX via trust or stored logon

- Subject: `SYS-1126ec7965->SYS-31e02fbdc6` · fingerprint `3886b86dac1062db`
- Evidence: `SYS-1126ec7965 (SBX) reaches SYS-31e02fbdc6 (PRD) via trusted/stored-logon RFC`
- Evidence chain: system:SYS-1126ec7965 -> system:SYS-31e02fbdc6
- Remediation: Remove trusted/stored-logon RFC from DEV/SBX toward PRD. Use a dedicated communication user with SNC, or route via QAS with change control.

#### TG002 · CRITICAL · Transitive trust chain into PRD

- Subject: `SYS-7d6c24a882->SYS-31e02fbdc6` · fingerprint `e13348edbac80ae4`
- Evidence: `transitive chain system:SYS-7d6c24a882 -> system:SYS-5ac1eeea27 -> system:SYS-31e02fbdc6 (1 intermediate hop(s))`
- Evidence chain: system:SYS-7d6c24a882 -> system:SYS-5ac1eeea27 -> system:SYS-31e02fbdc6
- Remediation: Break the chain: trust is transitive in effect. Remove at least one trusted/stored-logon hop so no non-PRD system reaches PRD.

#### TG005 · CRITICAL · Gateway reginfo allows any program (TP=*)

- Subject: `SYS-31e02fbdc6` · fingerprint `e00f0001fb621f13`
- Evidence: `gateway SYS-31e02fbdc6 reginfo: P TP=* HOST=* ACCESS=*`
- Evidence chain: external:INTERNET → gateway SYS-31e02fbdc6 reginfo: P TP=* HOST=* ACCESS=* → system:SYS-31e02fbdc6
- Remediation: Restrict reginfo to named TP programs from named hosts: P TP=<program> HOST=<host> ACCESS=<host>; end with D TP=*.

#### TG006 · CRITICAL · Gateway reginfo allows any host/access (HOST=* or ACCESS=*)

- Subject: `SYS-31e02fbdc6` · fingerprint `b72edc33289cbfd9`
- Evidence: `gateway SYS-31e02fbdc6 reginfo: P TP=* HOST=* ACCESS=*`
- Evidence chain: external:INTERNET → gateway SYS-31e02fbdc6 reginfo: P TP=* HOST=* ACCESS=* → system:SYS-31e02fbdc6
- Remediation: Pin HOST and ACCESS to the specific application/gateway hosts that may register programs.

#### TG007 · CRITICAL · Gateway secinfo allows any user (USER=*)

- Subject: `SYS-31e02fbdc6` · fingerprint `9e1689d8081612c9`
- Evidence: `gateway SYS-31e02fbdc6 secinfo: P USER=* HOST=*`
- Evidence chain: external:INTERNET → gateway SYS-31e02fbdc6 secinfo: P USER=* HOST=* → system:SYS-31e02fbdc6
- Remediation: Restrict secinfo to named users: P USER=<user> HOST=<host>; end with D USER=*.

#### TG008 · CRITICAL · Gateway secinfo allows any host (HOST=*)

- Subject: `SYS-31e02fbdc6` · fingerprint `3bdc3e21abc80e77`
- Evidence: `gateway SYS-31e02fbdc6 secinfo: P USER=* HOST=*`
- Evidence chain: external:INTERNET → gateway SYS-31e02fbdc6 secinfo: P USER=* HOST=* → system:SYS-31e02fbdc6
- Remediation: Pin secinfo HOST to the specific hosts allowed to start programs via the gateway.

#### TG009 · CRITICAL · Anonymous active ICF service on PRD

- Subject: `SYS-31e02fbdc6:SVC-75a45dbf40` · fingerprint `9de13cbe6e41ee50`
- Evidence: `icf.csv SYS-31e02fbdc6 (PRD) SVC-75a45dbf40 active=Y anonymous=Y auth_required=N`
- Evidence chain: external:INTERNET → service:SYS-31e02fbdc6:SVC-75a45dbf40 → system:SYS-31e02fbdc6
- Remediation: Deactivate the service or require authentication in SICF; anonymous PRD services must be explicitly justified and WAF-protected.

#### TG011 · CRITICAL · Stored dialog user in RFC destination to PRD

- Subject: `DEST-e88b5eecad` · fingerprint `f43f799cad9d159c`
- Evidence: `rfcdes DEST-e88b5eecad: SYS-5ac1eeea27 (QAS) -> SYS-31e02fbdc6 (PRD) trusted=Y stored_user=USER-1dae5768a5 user_type=DIALOG logon_security=NONE`
- Evidence chain: system:SYS-5ac1eeea27 → DEST-e88b5eecad → user:USER-1dae5768a5 → system:SYS-31e02fbdc6
- Remediation: Replace the stored dialog user with a restricted communication/system user, or remove stored logon and use trusted/SNC logon.

#### TG011 · CRITICAL · Stored dialog user in RFC destination to PRD

- Subject: `DEST-d9288288f0` · fingerprint `fd27b9146b4c94bd`
- Evidence: `rfcdes DEST-d9288288f0: SYS-1126ec7965 (SBX) -> SYS-31e02fbdc6 (PRD) trusted=N stored_user=USER-2848b1bdc0 user_type=DIALOG logon_security=NONE`
- Evidence chain: system:SYS-1126ec7965 → DEST-d9288288f0 → user:USER-2848b1bdc0 → system:SYS-31e02fbdc6
- Remediation: Replace the stored dialog user with a restricted communication/system user, or remove stored logon and use trusted/SNC logon.

#### TG012 · CRITICAL · Trusted RFC without logon security / SNC

- Subject: `DEST-e88b5eecad` · fingerprint `7f435e6eee80e320`
- Evidence: `rfcdes DEST-e88b5eecad: SYS-5ac1eeea27 (QAS) -> SYS-31e02fbdc6 (PRD) trusted=Y stored_user=USER-1dae5768a5 user_type=DIALOG logon_security=NONE`
- Evidence chain: system:SYS-5ac1eeea27 → DEST-e88b5eecad → system:SYS-31e02fbdc6
- Remediation: Enable SNC (or equivalent logon security) on the RFC destination and the trust relationship; do not rely on network position.

#### TG013 · CRITICAL · Dormant user holds wildcard S_RFC

- Subject: `SYS-7d6c24a882:USER-de692e4af1` · fingerprint `1e71f2cb40a5389e`
- Evidence: `usr02 SYS-7d6c24a882/USER-de692e4af1 last_logon=2023-01-15 (>180d before 2026-12-30 or never)`; `holds wildcard S_RFC role(s): ROLE-d7c3a26ef3`
- Evidence chain: user:USER-de692e4af1 → role:ROLE-d7c3a26ef3 → S_RFC wildcard
- Remediation: Lock/remove the dormant user or remove the wildcard role; review last-logon and validity for all privileged users.

#### TG003 · HIGH · Wildcard S_RFC grant

- Subject: `ROLE-d7c3a26ef3` · fingerprint `6a8190367f3f7f2d`
- Evidence: `agr1251 ROLE-d7c3a26ef3 S_RFC RFC_NAME low=* high=`; `agr1251 ROLE-d7c3a26ef3 S_RFC ACTVT low=* high=`
- Evidence chain: role:ROLE-d7c3a26ef3 → agr1251 ROLE-d7c3a26ef3 S_RFC RFC_NAME low=* high= → agr1251 ROLE-d7c3a26ef3 S_RFC ACTVT low=* high=
- Remediation: Replace RFC_NAME=* / ACTVT=* with the specific function groups and activity 16 only, per SU24/role design.

#### TG004 · HIGH · S_RFC grant held on a path toward PRD

- Subject: `USER-ae053ef9a4:ROLE-a5fe8fd1d9:SYS-7d6c24a882` · fingerprint `e093a78fdcf7b134`
- Evidence: `agr1251 ROLE-a5fe8fd1d9 S_RFC RFC_NAME low=SYST high=`; `user USER-ae053ef9a4 holds ROLE-a5fe8fd1d9 and exists in SYS-7d6c24a882 (DEV)`
- Evidence chain: user:USER-ae053ef9a4 → role:ROLE-a5fe8fd1d9 → system:SYS-7d6c24a882 -> system:SYS-5ac1eeea27 -> system:SYS-31e02fbdc6
- Remediation: Remove the S_RFC grant from users in systems that can reach PRD, or break the RFC/trust path into PRD.

#### TG005 · HIGH · Gateway reginfo allows any program (TP=*)

- Subject: `SYS-7d6c24a882` · fingerprint `76f85c63f192efbe`
- Evidence: `gateway SYS-7d6c24a882 reginfo: P TP=* HOST=* ACCESS=*`
- Evidence chain: external:INTERNET → gateway SYS-7d6c24a882 reginfo: P TP=* HOST=* ACCESS=* → system:SYS-7d6c24a882
- Remediation: Restrict reginfo to named TP programs from named hosts: P TP=<program> HOST=<host> ACCESS=<host>; end with D TP=*.

#### TG006 · HIGH · Gateway reginfo allows any host/access (HOST=* or ACCESS=*)

- Subject: `SYS-7d6c24a882` · fingerprint `9cfa34ff3d3c361a`
- Evidence: `gateway SYS-7d6c24a882 reginfo: P TP=* HOST=* ACCESS=*`
- Evidence chain: external:INTERNET → gateway SYS-7d6c24a882 reginfo: P TP=* HOST=* ACCESS=* → system:SYS-7d6c24a882
- Remediation: Pin HOST and ACCESS to the specific application/gateway hosts that may register programs.

#### TG010 · HIGH · Active ICF service without authentication

- Subject: `SYS-31e02fbdc6:SVC-75a45dbf40` · fingerprint `17b0c0e9d673cab4`
- Evidence: `icf.csv SYS-31e02fbdc6 (PRD) SVC-75a45dbf40 active=Y anonymous=Y auth_required=N`
- Evidence chain: external:INTERNET → service:SYS-31e02fbdc6:SVC-75a45dbf40 → system:SYS-31e02fbdc6
- Remediation: Set logon/authentication required in SICF, or deactivate the service if unused.

#### TG012 · HIGH · Trusted RFC without logon security / SNC

- Subject: `DEST-e26175b35f` · fingerprint `7aa950a1436de2e0`
- Evidence: `rfcdes DEST-e26175b35f: SYS-7d6c24a882 (DEV) -> SYS-5ac1eeea27 (QAS) trusted=Y stored_user=USER-537813bb24 user_type=SYSTEM logon_security=NONE`
- Evidence chain: system:SYS-7d6c24a882 → DEST-e26175b35f → system:SYS-5ac1eeea27
- Remediation: Enable SNC (or equivalent logon security) on the RFC destination and the trust relationship; do not rely on network position.

#### TG014 · HIGH · RFC/trust target is an external or unknown system

- Subject: `DEST-699a9cfb2e:SYS-8b47dae1ec` · fingerprint `49caf8d4722502b6`
- Evidence: `rfcdes DEST-699a9cfb2e: SYS-7d6c24a882 (DEV) -> SYS-8b47dae1ec (UNKNOWN) trusted=N stored_user=USER-331ab4a9f1 user_type=COMMUNICATION logon_security=NONE`
- Evidence chain: system:SYS-7d6c24a882 → DEST-699a9cfb2e → external:SYS-8b47dae1ec
- Remediation: Identify the target, add it to the system inventory with its environment, or delete the destination/trust if obsolete.

#### TG015 · HIGH · Trust valid for all clients (*)

- Subject: `SYS-5ac1eeea27->SYS-31e02fbdc6` · fingerprint `e0379a4874dc1fb3`
- Evidence: `trust.csv: SYS-31e02fbdc6 trusts SYS-5ac1eeea27 client=* valid=Y`
- Evidence chain: system:SYS-5ac1eeea27 → trust client=* → system:SYS-31e02fbdc6
- Remediation: Restrict trust validity to the specific client(s) required in SMT1/SMT2.

#### TG016 · HIGH · Wildcard S_ICF grant

- Subject: `ROLE-b1c24d934d` · fingerprint `344d2f90a074d4f4`
- Evidence: `agr1251 ROLE-b1c24d934d S_ICF ICF_VALUE low=* high=`
- Evidence chain: role:ROLE-b1c24d934d → agr1251 ROLE-b1c24d934d S_ICF ICF_VALUE low=* high=
- Remediation: Replace ICF_VALUE=* with the specific ICF services the role needs.

#### TG010 · MEDIUM · Active ICF service without authentication

- Subject: `SYS-7d6c24a882:SVC-456fe393dc` · fingerprint `5388b6a91e4a7e26`
- Evidence: `icf.csv SYS-7d6c24a882 (DEV) SVC-456fe393dc active=Y anonymous=N auth_required=N`
- Evidence chain: external:INTERNET → service:SYS-7d6c24a882:SVC-456fe393dc → system:SYS-7d6c24a882
- Remediation: Set logon/authentication required in SICF, or deactivate the service if unused.

## Input evidence (SHA-256)

| File | Bytes | Rows | SHA-256 |
|---|---|---|---|
| agr_users.csv | 73 | 3 | `0ad518249228fcc6a7277a8382de7501c4ddda2917cf26cc6b604d00a240d72e` |
| agr1251.csv | 192 | 6 | `4519024dd711e4c9715e34126320396b28bf9d9fbb3055a64e6d5360fd0bd71a` |
| gateway.csv | 139 | 2 | `030386256a8737f3dd01ee40d132208bc61cf6ac8611b6664fbcc20ef4db0dd7` |
| icf.csv | 134 | 3 | `93a7e37edef919e3a2e84cb90dc8599331b921f23bfa7b2c9e2c6e86e6688082` |
| rfcdes.csv | 283 | 4 | `a8e4c3303ecd6e2504e57b29a974ce8f789a4775836bde1c31f43950afd005f3` |
| systems.csv | 156 | 4 | `16155394258661170560a18a5b2a8de68a58f2aee168ead827a94d2f7a418b2e` |
| trust.csv | 64 | 2 | `e76d94af69451f5ae495cb67824a2a9c1bbfa860b021e47fb5029020f9fd9d73` |
| usr02.csv | 170 | 4 | `e154bf009a7c7152eedd5591f3de8b593247961a4ad7fbb9aaa4f9aee79e6cc6` |

Verdicts: EXPOSED = critical finding present · CAUTION = non-critical findings · CONTAINED = no findings and complete inputs · INCOMPLETE = missing input, never SAFE.
