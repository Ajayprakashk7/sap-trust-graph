# Contributing

Thanks for helping. Small, evidence-backed changes win.

1. Fork, branch, `npm install`, `npm test` (Node ≥ 20).
2. New rules need: catalogue entry in `src/rules.ts`, fixture coverage, a test that fires it and one that does not, and docs in `docs/rules.md`.
3. Fictional data only — never commit real SIDs, hosts, users or landscape exports.
4. Zero runtime dependencies is a feature; discuss before adding any.
5. Keep the offline guarantee: no network calls, ever.

See ISSUES.md for good first issues.
