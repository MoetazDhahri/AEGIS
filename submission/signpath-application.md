# SignPath Foundation application: draft answers

Submit at <https://signpath.org/foundation> (the form asks for your name and email, and you accept their terms: an
agent cannot do this for you). Check each answer against the current form before sending. **Do not apply until the
two blockers below are done.**

## Blockers (yours)

1. **Choose an OSI-approved license** (decision D-017) and add `LICENSE`. MIT or Apache-2.0 both qualify. Then the
   `package.json` license field and `vsce --skip-license` can be fixed.
2. **Make the repository public.** The Foundation only signs open-source projects. Before you do, check the history
   for anything private: secrets, personal data, the Neon or Render details.

## Draft answers

| Field | Answer |
|---|---|
| Project name | AEGIS Audit |
| Repository | `https://github.com/MoetazDhahri/AEGIS` (public once you flip it) |
| Homepage | `https://aegis-landing.onrender.com/` |
| License | the one you choose (OSI-approved) |
| What it is | A local-first security auditor for tool-using AI agents: it maps where untrusted input can reach a privileged tool, proves routes with harmless attacks on synthetic agents, drafts a tighter policy and re-tests. Defensive only, no telemetry. |
| What would be signed | `aegis.exe` (PyInstaller one-file build) from the GitHub Actions `release.yml`, then the Studio installer |
| Build system | GitHub Actions, GitHub-hosted runners, actions pinned by commit SHA |
| Maintainer | Moetaz Dhahri (`@MoetazDhahri`) |
| Project status, honestly | A TuniHack 12.0 hackathon project, released as `v0.1.0` in November 2026. New, with no external users yet. Expect questions about reputation and activity. |
| Code signing policy page | [`CODE_SIGNING_POLICY.md`](../CODE_SIGNING_POLICY.md) |
| Security and malware | The tool attacks only registered synthetic demo agents on loopback with mock tools. It never contacts third parties. Source, tests (876) and the threat model are in the repository. |

## After approval

1. Add the repository variable `SIGNPATH_ORGANIZATION_ID` and the secret `SIGNPATH_API_TOKEN` in GitHub.
2. In SignPath, create the project `aegis-audit` with the signing policy `release-signing` and use
   [`packaging/signpath/artifact-configuration.xml`](../packaging/signpath/artifact-configuration.xml) as its artifact
   configuration (the slugs match `release.yml`).
3. Push a version tag. Approve the request in SignPath. Check the signature with
   `Get-AuthenticodeSignature .\aegis.exe`, then update the README, the landing page and `docs/DISTRIBUTION.md`
   section 6 (governance branch). Only then say the download is signed.
