# landing/ - Role C only
Read the root CLAUDE.md first (rules R1-R17). This file only adds local rules.
- Static page, **no JavaScript, no analytics, no external requests** (T29, M5, R11). CSP stays `default-src 'none'; style-src 'self'; img-src 'self'`.
- Hashes, sizes and file names come only from `scripts/build_landing.py` reading real artifacts. Never type a hash or version by hand.
- Copy obeys R14 (no "safe/secure/guaranteed") and must say the builds are unsigned until a certificate exists.
- Do not run the generator or host the page unless the user asks (root CLAUDE.md section 15). Spec: docs/DISTRIBUTION.md section 4.
- Admin demo: `admin.template.html` + `admin.css`, rendered by the same generator from `evidence/results/*.json`. It must stay static and honest: no live company, no sign-in, no invented row or count, and the triage queue always says a person approves.
