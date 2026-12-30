# Rules TG000–TG016

Every finding carries severity, evidence rows, an evidence chain (graph path),
a stable fingerprint, and remediation. Run `node dist/cli.js rules` for the
live catalogue.

| ID | Check | Severity |
|---|---|---|
| TG000 | Missing input — UNKNOWN, verdict INCOMPLETE | unknown |
| TG001 | PRD reachable from DEV/SBX via trusted/stored-logon RFC (BFS) | critical |
| TG002 | Transitive trust chain into PRD (≥1 intermediate system) | critical |
| TG003 | Wildcard S_RFC (`RFC_NAME=*` or `ACTVT=*`) | high |
| TG004 | Specific S_RFC grant held by a user in a non-PRD system that reaches PRD | high |
| TG005 | Gateway reginfo `TP=*` (permit rule) | critical on PRD, else high |
| TG006 | Gateway reginfo `HOST=*` or `ACCESS=*` | critical on PRD, else high |
| TG007 | Gateway secinfo `USER=*` | critical on PRD, else high |
| TG008 | Gateway secinfo `HOST=*` | critical on PRD, else high |
| TG009 | Anonymous active ICF service on PRD | critical |
| TG010 | Active ICF service without authentication | high on PRD, else medium |
| TG011 | Stored dialog user in RFC destination to PRD | critical |
| TG012 | Trusted RFC with no logon security/SNC | critical to PRD, else high |
| TG013 | Dormant (>`dormantDays`, default 180, or never logged on), unlocked user with wildcard S_RFC | critical |
| TG014 | RFC/trust source or target not in the system inventory | high if trusted/stored, else medium |
| TG015 | Trust valid for all clients (`client=*`) | high into PRD, else medium |
| TG016 | Wildcard S_ICF (`low=*`) | high |

Graph edges: `trusted-rfc`, `stored-logon-rfc`, `gateway-register`,
`gateway-start`, `icf-anonymous`, `icf-no-auth`, `service-in-system`,
`role-grants` (S_RFC/S_ICF), `user-has-role`, `user-in-system`,
`system-has-client`, `client-in-system`. Dangerous-path BFS uses only the
first seven. Trust direction: the trusting system accepts logons from the
trusted system, so movement is trusted → trusting.
