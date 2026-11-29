# Code signing policy

> **Status: draft, not in force.** AEGIS Audit builds are **unsigned today**. This page is what we intend to publish
> if the [SignPath Foundation](https://signpath.org/foundation) approves the project for its free open-source signing
> service. Until a signed release exists, do not describe any AEGIS download as signed. Check the wording against the
> Foundation's current conditions before submitting.

## What would be signed

- `aegis-<version>-windows-x64.exe`, the command-line program, built from this repository by the GitHub Actions
  workflow [`release.yml`](.github/workflows/release.yml).
- Later, once their build runs in CI too: the AEGIS Studio installer and the Studio executable.
- Never signed: the VS Code extension (`.vsix`, sideloaded), documentation, the landing page.

Only artifacts built by that workflow from a version tag of this repository are submitted for signing. Nothing
built on a personal computer is signed.

## Roles

| Role | Who | What they do |
|---|---|---|
| Author and committer | [@MoetazDhahri](https://github.com/MoetazDhahri) and any contributor whose pull request is merged | Write the code |
| Reviewer | the repository owner | Reviews and merges every change that reaches `main` |
| Approver | the repository owner | Approves each signing request in SignPath after the release workflow has built the artifact |

A signing request is approved by a person for each release. It is never automatic.

## Attribution

Once approved, signed releases will carry this notice here, in the README and on the download page:

> Free code signing provided by [SignPath.io](https://signpath.io), certificate by
> [SignPath Foundation](https://signpath.org).

## Privacy

AEGIS Audit does not collect, store or send personal data about its users, and it has no telemetry.
It runs on your machine. The only outside network call is to the language-model provider you configure yourself.
The optional company admin server receives reviews only after a person enrolls the machine with a token; file
contents are never sent. Details: [`SECURITY.md`](SECURITY.md).

## What a signature means

A signature shows that the file was built by this project's release workflow and approved by its maintainers. It
does not say the software is free of flaws. AEGIS reports "the tested paths held", never "secure".
Published SHA-256 checksums remain the way to verify a download.
