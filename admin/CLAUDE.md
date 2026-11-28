# admin/ - Role C only
Read the root CLAUDE.md first (rules R1-R17). This file only adds local rules.
- AEGIS Admin is the server each company hosts for itself (code: src/aegis/cli/admin/, deploy: Dockerfile.admin and render.yaml, guide: admin/README.md). Nothing reaches the AEGIS developers (R11).
- Machines report only after a person enrolls them with an admin-issued token. Device keys and tokens are stored as SHA-256 digests.
- Admin access: Clerk session tokens verified locally, organization admin role (or AEGIS_ADMIN_USER_IDS). Never a password store of our own.
- The dashboard renders machine data with textContent only. Attacks never run from here: dynamic proof stays on registered loopback targets (R4).
