# Contributing

Thanks for helping keep IIS verdicts honest.

- `npm ci && npm test` builds with strict TypeScript and runs the
  unit and end-to-end suites.
- New verdict logic needs a test, especially for any path that could
  return PATCHED, NOT-AFFECTED or exit 0. Absence of evidence must
  never become a safe verdict.
- KB and build table changes need a source and a check date in the
  README sources section.
- Public content is English and ASCII only; `node scripts/preflight.js`
  enforces it. Use "-" instead of em or en dashes.
- No exploit content, request patterns or proof-of-concept material.
