# Security policy

## Scope

This policy covers the AEGIS code and the unsigned evaluation builds published in
[`MoetazDhahri/AEGIS-downloads`](https://github.com/MoetazDhahri/AEGIS-downloads). It does **not** authorise testing
against third-party agents, services or data.

AEGIS is defensive tooling. By design it only attacks agents that are:

- built into the repository or explicitly registered as ours,
- reachable on loopback,
- backed by mock tools and synthetic records.

There is no attack mode, no payload library and no telemetry.

## Reporting a vulnerability

Please use GitHub's private vulnerability reporting / a security advisory on the source repository. Do not open a public
issue with a working exploit or a real secret. Include:

- the affected version or commit,
- a minimal reproduction that uses the synthetic demo agents,
- the impact and any suggested fix.

Do not test against real systems, do not include real personal data, and do not publish a working exploit before a fix
is available.

## Known limits (not vulnerabilities by themselves)

- The oracle recognises a fixed list of encodings; F3 documents 15 missed patterns out of 33.
- Conservative taint rules can block legitimate actions; this is measured and reported.
- The static analyzer trusts the manifest; an undeclared tool or source is invisible.
- The generated policy is not applied to a real configuration without a person's approval.
- The Windows builds are unsigned. Verify the published SHA-256 before running them.
- The license is not decided yet; the builds are evaluation artifacts, not a licensed product release.
