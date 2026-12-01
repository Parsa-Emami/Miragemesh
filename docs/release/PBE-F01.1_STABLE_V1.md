# PBE-F01.1 — Stable 1.0.0 migration gate

The existing release v0.0.1 was published on 2026-11-04 as non-draft/non-prerelease. C40 contains historical installation evidence for that version. It is not a semantic v1.0.0 release. The historical evidence, tag, asset bytes and signing metadata must never be relabelled or overwritten.

The new read-only workflow independently downloads the real v0.0.1 assets, checks pinned archive/key digests and GitHub workflow attestations, installs and repeats the installed reference workload on a clean supported host. It inventories tracked source files containing old version references without changing them. It never writes a release.

Stable 1.0.0 remains gated on an explicit version-consistent candidate (package and engine runtime, lockfile, distribution manifest and release tests, revision greater than 1), full fresh C39 exact-source proofs, and authenticated upgrade and rollback from the real v0.0.1 release with preserved accepted evidence. The release workflow must distinguish a fresh install from upgrade rehearsal and verify the old and new trust keys independently. Keep historical records untouched and never claim a stable v1 until the new published bytes actually pass the installed-host and upgrade tests. No new tag is created by this prerequisite.
