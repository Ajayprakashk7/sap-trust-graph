# sap-trust-graph snapshot diff

Verdict: **CONTAINED → EXPOSED**

## New findings (22)

- TG001 critical D01->P01 — PRD reachable from DEV/SBX via trust or stored logon
- TG001 critical S01->P01 — PRD reachable from DEV/SBX via trust or stored logon
- TG002 critical D01->P01 — Transitive trust chain into PRD
- TG005 critical P01 — Gateway reginfo allows any program (TP=*)
- TG006 critical P01 — Gateway reginfo allows any host/access (HOST=* or ACCESS=*)
- TG007 critical P01 — Gateway secinfo allows any user (USER=*)
- TG008 critical P01 — Gateway secinfo allows any host (HOST=*)
- TG009 critical P01:/sap/bc/soap/rfc — Anonymous active ICF service on PRD
- TG011 critical Q01_TO_P01 — Stored dialog user in RFC destination to PRD
- TG011 critical SBX_TO_P01 — Stored dialog user in RFC destination to PRD
- TG012 critical Q01_TO_P01 — Trusted RFC without logon security / SNC
- TG013 critical D01:DORMANT_USER — Dormant user holds wildcard S_RFC
- TG003 high Z_ALL_RFC — Wildcard S_RFC grant
- TG004 high DEV_USER:Z_PRD_RFC:D01 — S_RFC grant held on a path toward PRD
- TG005 high D01 — Gateway reginfo allows any program (TP=*)
- TG006 high D01 — Gateway reginfo allows any host/access (HOST=* or ACCESS=*)
- TG010 high P01:/sap/bc/soap/rfc — Active ICF service without authentication
- TG012 high D01_TO_Q01 — Trusted RFC without logon security / SNC
- TG014 high D01_TO_EXT:X99 — RFC/trust target is an external or unknown system
- TG015 high Q01->P01 — Trust valid for all clients (*)
- TG016 high Z_ICF_ALL — Wildcard S_ICF grant
- TG010 medium D01:/sap/bc/gui — Active ICF service without authentication

## Removed findings (0)

- none

## New edges (25)

- client:S01:100 → system:S01 [client-in-system] 100
- external:INTERNET → service:D01:/sap/bc/gui [icf-no-auth] /sap/bc/gui
- external:INTERNET → service:P01:/sap/bc/soap/rfc [icf-anonymous] /sap/bc/soap/rfc
- external:INTERNET → system:D01 [gateway-register] P TP=* HOST=* ACCESS=*
- external:INTERNET → system:P01 [gateway-register] P TP=* HOST=* ACCESS=*
- external:INTERNET → system:P01 [gateway-start] P USER=* HOST=*
- role:Z_ALL_RFC → service:capability:S_RFC:ACTVT=* [role-grants] S_RFC ACTVT=*
- role:Z_ALL_RFC → service:capability:S_RFC:RFC_NAME=* [role-grants] S_RFC RFC_NAME=*
- role:Z_ICF_ALL → service:capability:S_ICF:ICF_VALUE=* [role-grants] S_ICF ICF_VALUE=*
- role:Z_PRD_RFC → service:capability:S_RFC:ACTVT=16 [role-grants] S_RFC ACTVT=16
- role:Z_PRD_RFC → service:capability:S_RFC:RFC_NAME=SYST [role-grants] S_RFC RFC_NAME=SYST
- service:D01:/sap/bc/gui → system:D01 [service-in-system] /sap/bc/gui
- system:D01 → external:X99 [stored-logon-rfc] D01_TO_EXT
- system:D01 → system:Q01 [stored-logon-rfc] D01_TO_Q01
- system:D01 → system:Q01 [trusted-rfc] D01_TO_Q01
- system:Q01 → system:P01 [stored-logon-rfc] Q01_TO_P01
- system:Q01 → system:P01 [trusted-rfc] Q01_TO_P01
- system:Q01 → system:P01 [trusted-rfc] trust:Q01->P01
- system:S01 → client:S01:100 [system-has-client] 100
- system:S01 → system:P01 [stored-logon-rfc] SBX_TO_P01
- user:BASIS_USER → role:Z_ICF_ALL [user-has-role] Z_ICF_ALL
- user:DEV_USER → role:Z_PRD_RFC [user-has-role] Z_PRD_RFC
- user:DORMANT_USER → role:Z_ALL_RFC [user-has-role] Z_ALL_RFC
- user:DORMANT_USER → system:D01 [user-in-system] D01
- user:QAS_USER → system:Q01 [user-in-system] Q01

## Removed edges (6)

- role:Z_ICF_LIMITED → service:capability:S_ICF:ICF_VALUE=/sap/bc/gui [role-grants] S_ICF ICF_VALUE=/sap/bc/gui
- role:Z_RFC_LIMITED → service:capability:S_RFC:ACTVT=16 [role-grants] S_RFC ACTVT=16
- role:Z_RFC_LIMITED → service:capability:S_RFC:RFC_NAME=SRFC [role-grants] S_RFC RFC_NAME=SRFC
- system:P01 → system:Q01 [stored-logon-rfc] P01_TO_Q01
- user:DEV_USER → role:Z_ICF_LIMITED [user-has-role] Z_ICF_LIMITED
- user:DEV_USER → role:Z_RFC_LIMITED [user-has-role] Z_RFC_LIMITED

New nodes: client:S01:100, external:X99, role:Z_ALL_RFC, role:Z_ICF_ALL, role:Z_PRD_RFC, service:capability:S_ICF:ICF_VALUE=*, service:capability:S_RFC:ACTVT=*, service:capability:S_RFC:RFC_NAME=*, service:capability:S_RFC:RFC_NAME=SYST, service:D01:/sap/bc/gui, system:S01, user:DORMANT_USER, user:QAS_USER
Removed nodes: role:Z_ICF_LIMITED, role:Z_RFC_LIMITED, service:capability:S_ICF:ICF_VALUE=/sap/bc/gui, service:capability:S_RFC:RFC_NAME=SRFC
