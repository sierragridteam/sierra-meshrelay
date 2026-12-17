# CLAUDE.md

Instructions for AI agents working in this repo. See README.md for what the repo is and how to build and test it.

## Commits

- Don't add `Co-Authored-By:` trailers (or any other AI attribution, such as a "Generated with" footer) to commit messages or pull request descriptions. `.claude/settings.json` turns off Claude Code's default commit trailer; follow the same rule with any other tool.

## Public repo

This repo is public. Before pushing, check that nothing secret or private is staged: tokens (`smb_…`, `smc_…`), `.envrc`, private LAN addresses, node pubkeys of real hosts. `docs/live-testing.md` stays local (it's gitignored).

## Release signing

Releases are signed in CI (`cmd/signrelease`, secret `MESHBRIDGE_RELEASE_SIGNING_KEY`) and bridges auto-update only to releases that verify against the public key in `internal/update`. The private key's only local copy is `.secrets/` (gitignored): never commit, print or log it. Changing the key means shipping a release, signed with the old key, that trusts the new one.

A second, post-quantum signature (ML-DSA-65, secret `MESHBRIDGE_RELEASE_SIGNING_KEY_MLDSA`, asset `SHA256SUMS.mldsa.sig`) is required by any build whose `releaseKeyMLDSA` constant is set, which it is since the first release after v0.17.0. The same rules apply to its seed. Don't change or empty that constant, and don't generate a new key, unless the owner asks: a bridge that has the key built in refuses every release without a valid ML-DSA signature (README, "Release signing"). Never change the format or content of `SHA256SUMS.sig`: bridges in the field check it.

## Changes that touch the relay

The relay library is deployed by `sierragridteam/sierra-data` (`cmd/mesh-relay`), which deploys from its `main`. Ship a relay change by tagging a release here, then bumping `github.com/sierragridteam/sierra-meshrelay` in sierra-data through a pull request. Never push to sierra-data's `main`.
