# Agent Instructions

## Engineering approach

- Before implementing or changing a provider, study its official CLI (how it signs in, stores and refreshes credentials, and which variables its tools read) and the established tools in [docs/tools/README.md](docs/tools/README.md). Adopt proven patterns when they fit, and record what was learned in `docs/landscape.md`, `docs/research.md` or the provider's notes in `docs/providers/`.
- AWS, Cloudflare and GitHub announcements that could change omnifob are tracked in `docs/news/`, which a daily workflow extends from the `garysassano/news-archive` raw archive. Check the provider's file before working on it, and when a change implements an announcement or rules it out, set its status there in the same PR.
- Keep provider code in `omnifob-core` and the command line in `omnifob`, so the core stays usable as a library.
- Choose the leanest design that meets the project's needs. Judge each command, config key and abstraction by whether it earns its place in a fresh design. Existing usage alone never justifies keeping it. Never change how omnifob works to ease migration. Offer or retain a migration path only when it fits the design cleanly. Otherwise drop it and state in the release notes what users must set up from scratch. While the version is `0.x`, backward compatibility is not a default requirement for config keys, state files or commands: prefer a clean break with a concrete benefit, move callers, tests and docs together, and name the break in the release notes. Do not keep refusal shims for renamed keys or types (serde, `fob config check` and the release notes carry them), and keep reference docs describing the current design only; history lives in `docs/decisions.md` and release notes.
- Never print or commit secret values: bootstrap tokens, minted tokens, SSO tokens or role credentials. Write them to a private scratch file when a test needs one, and delete it afterwards.

## Pull requests

Changes go through a pull request, squash-merged after CI passes on Linux, macOS and Windows; `main` carries one commit per PR. Independent changes are separate PRs off `main`, each merged as soon as it is green, without waiting for the others; a change that cannot build without another may be stacked on it, and in a stack the Linux, macOS and Windows jobs run only on the top PR, which is merged with the PRs below it once CI passes there. A small change (a typo, a log line) may go straight to `main`. The Apple release archives are built on pushes to `main` only, so check CI there after a change to the build or its targets. Releases batch the merged PRs in their notes.

PR titles, and so the commits on `main`, follow [Conventional Commits](https://www.conventionalcommits.org/): `<type>(<scope>): <description>`, checked by `.github/workflows/pr-title.yml`. Types: `feat`, `fix`, `docs`, `refactor`, `perf`, `test`, `build`, `ci`, `chore`, `revert`, `style`. The scope is optional and names the provider or area (`aws`, `gcp`, `azure`, `cloudflare`, `github`, `token`, `command`, `vault`, `config`, `cli`, `deps`, `release`). Mark a breaking change with `!` before the colon and name it in the body. Direct commits to `main` follow the same format.

Put backticks around code identifiers in PR titles, as in ``fix(github): make the `gh` shim work in Git Bash``.

Issues use three labels besides GitHub's defaults: `tracking` for checklists and watch lists that stay open across PRs, `upstream` for work waiting on a provider or platform change, and `needs-live-test` for checks against real accounts. Repository issue statuses track lifecycle (`Draft` while scoping, `Backlog` without an immediate commitment, `Todo` once ready and unblocked, `In progress` while active, `In review` once a PR is open, and `Done`, `Not planned` or `Duplicate` to close), while labels explain what kind of work it is or why it waits; do not add redundant status labels. Use sub-issues for independently completable slices of a finite parent tracker (such as `#102`, not permanent rolling inboxes like `#221`), and never attach private planning or security triage material as a public issue artifact.

Before pushing, run `cargo fmt --all`, `CARGO_BUILD_WARNINGS=deny cargo clippy --all-targets`, `cargo test`, `cargo deny --locked check`, `CARGO_BUILD_WARNINGS=deny cargo doc --workspace --no-deps` and (on a clean tree) `cargo package --workspace --locked --no-verify`. Format Markdown and YAML with `biome format --write`, then run `biome check .`, `arbitre`, `shellcheck docs/tools/*.sh`, `shfmt -d docs/tools crates/omnifob/tests/shells`, `docs/tools/refresh.test.sh` and `../news-archive/inbox/check.sh --news-dir docs/news`, as CI does.

Workflows name actions by major version (`actions/checkout@v7`), and `.github/workflows/actions.lock` pins each to a commit, transitive actions included. After changing a `uses:`, run `gh actions-lock --no-narrow` and commit the lockfile; `gh actions-lock --no-narrow --relock` takes new releases. CI checks the lockfile on every pull request.

## Documentation

- `README.md` stays short: what omnifob is, installation, a quick start with the smallest config per provider, migration pointers and the agent story. Reference material (every config key, every command, formats for other tools) goes in `docs/guides/`, design and research in `docs/`.
- When a provider is added or its handling changes, update the table in `docs/providers/README.md` and the provider's notes.
- Record design decisions with their reasons in `docs/decisions.md`.

## Live tests

Mocks cover the API calls (`wiremock` in `crates/omnifob-core/tests`), and `crates/omnifob/tests` runs the `fob` binary end to end against mocks and a plaintext test store; confirm provider behaviour live when it matters.

- Point `OMNIFOB_CONFIG` and `XDG_STATE_HOME` at a scratch directory, so the maintainer's config and profiles stay untouched. The keychain is shared, so integration names must match the signed-in ones.
- Use `fob exec --revoke` for Cloudflare tokens a test needs, so none outlive it.
- Delete anything created in a cloud account (buckets, roles, tokens) before finishing, and check that it is gone.
- In committed material and reports, refer to accounts and profiles generically, never by their IDs or names.

## Releasing

Release notes live only in GitHub releases; there is no CHANGELOG.md. They are written once, in the signed tag's message, and the release workflow copies them into the release.

1. Bump `version` in the workspace `Cargo.toml`, the `omnifob-core` requirement in `crates/omnifob/Cargo.toml` and `metadata.fob-version` in `skills/omnifob/SKILL.md` (a test checks it); build so `Cargo.lock` follows. Commit as `chore(release): X.Y.Z` and push.
2. Wait for CI to pass on that commit.
3. Write the notes: first line `omnifob vX.Y.Z`, a blank line, then Markdown with `### Added`, `### Changed`, `### Fixed`, `### Security` as needed, written for users rather than as a commit list.
4. Tag with **`--cleanup=verbatim`**, otherwise Git drops every line starting with `#` and the headings disappear:

   ```sh
   git tag -s --cleanup=verbatim -F notes.md vX.Y.Z <commit>
   git push origin vX.Y.Z
   ```

5. The release workflow first refuses a tag whose version differs from the three files of step 1, or that is not annotated and signed by a key in `.github/release-signers` on `main` with the `omnifob vX.Y.Z` line and `###` headings; nothing is published then, so delete the tag (`git push origin :refs/tags/vX.Y.Z`, `git tag -d vX.Y.Z`) and create it again. It then builds the binaries, checks each archive's contents and runs its programs, publishes them with build provenance (GitHub records each asset's SHA-256 digest, so there is no checksum file), uses the tag message after its first line as the release text, and then publishes `omnifob-core` and `omnifob` to crates.io via Trusted Publishing (`crates-io-publishing` environment).
6. Check the release page, the downloads against each asset's `digest` in the API, `gh attestation verify`, `mise use github:garysassano/omnifob@X.Y.Z`, and `cargo binstall omnifob --version X.Y.Z` (the `github-releases` skill has the commands).

To fix the notes of a published release, edit the release on GitHub (`gh release edit vX.Y.Z --notes-file ...`); tags are not rewritten.

When a job fails after the GitHub release exists, the tag is published: never delete or move it.

- Check what went out: `gh release view vX.Y.Z` (six assets), and whether crates.io has each crate's version (`https://index.crates.io/om/ni/omnifob-core` and `.../omnifob`).
- Rerun only the failed jobs (`gh run rerun <run id> --failed`). The crates step publishes only the crates crates.io lacks, so it recovers after the library went out and the CLI did not. The release job does not recover once `gh release create` has run; upload missing assets with `gh release upload vX.Y.Z <files> --clobber` from the run's artifacts instead.
- A defect in what was published is fixed by a new patch release, not by replacing it: crates.io versions can only be yanked.
