# Release process: stage, verify, promote (from v0.9.0m)

Owner decision Q-TAG1, variant B (#559). Before this change a tag push published the images (including `latest-m`)
and the GitHub Release immediately, so the image checks (B10, B13) could only run after publication. Now
`.github/workflows/release.yml` runs only by hand and publishes nothing until every check has passed on the exact
artifacts and the owner has approved the promotion.

## What the workflow guarantees

| Requirement | How |
|---|---|
| Built and verified before promotion | Every image is built once and pushed **by digest only** into a private staging package (`ghcr.io/<owner>/artex-staging`, `-staging-runner`, `-staging-worker`, `-staging-egress-proxy`, `-staging-signal`). The archives and `SHA256SUMS` are built and checked in the same run. No job that produces a release artefact restores an Actions cache (npm, Go, BuildKit), so another run's cache cannot reach a shipped file. |
| Signed before promotion | `attest-staged` (the only job with `id-token: write`; it checks out no code) makes a Sigstore provenance attestation for every staged digest. `verify-images` verifies it (`gh attestation verify`: this workflow, this commit, a GitHub-hosted runner). The owner's signature covers the same digests before the approval: the signed release tag's message must be the release statement of the run's manifest (`scripts/release/release-statement.sh`), and `promote-images` checks the tag signature (GitHub verification and `release-signers`) and the message. |
| B10 / B13 / B14 on the real digests | `verify-images` scans each staged digest with trivy (pinned version and archive checksum) and requires every HIGH/CRITICAL (package, ID) to be listed for that image in the appendix of `docs/release/<version>-residual-risk.md` (`scripts/release/scan-register-gate.py`); it checks the SPDX SBOM and the SLSA provenance on each digest. `release-assets` checks `SHA256SUMS`. `security-audit` audits the candidate commit with `release_candidate` and `candidate_sha` (B14). |
| Promoted without a rebuild | `promote-images` (`scripts/release/promote-digests.sh`) validates the whole manifest first, then copies each verified digest to its public package with `docker buildx imagetools create` and asserts that every new tag resolves to the verified digest, then checks SBOM, provenance and the Sigstore attestation again on the public reference. The staged attestation is verified before each copy. |
| Nothing public before validation and approval | No staging package may be anonymously readable (`scripts/release/ghcr-private-probe.sh`, before and after the push; it fails closed when it cannot tell). `promote-images` runs in the `release-publish` environment and needs every validation job; the public version tags, `latest-m` (moved last) and the GitHub Release (`publish-release`, created as a draft, asset digests checked, then published) come only after the approval. |
| A failed check blocks publication | `promote-images` needs `preflight`, `stage-images`, `attest-staged`, `verify-images`, `release-assets`, `security-audit`, `signal-test`, `verify-config` (the example deployment's `ARTEX_VERSION` equals the version) and `manifest`; a failed, cancelled or skipped job stops it. The preflight of a release run refuses to start when `release-publish` has no required reviewer, when the version already has a public image tag or a GitHub Release, or when an existing tag points elsewhere. |

The workflow never creates, moves or deletes a git tag. There is no tag-push trigger: pushing `vX.Y.Zm` publishes
nothing (the `security-audit` workflow still runs on it). The former Docker Hub job is removed: it rebuilt the image
on a tag push, outside the verified path, and was never enabled.

## One-time settings (owner)

1. **Environment `release-publish`**: Settings → Environments → New environment `release-publish`; *Required
   reviewers*: the owner; *Deployment branches and tags*: selected branches `release-candidate/*` (and `main` if
   releases are dispatched from it). Leave *Prevent self-review* off: the run is dispatched with the owner's account,
   and self-review blocking would make the approval impossible. *Allow administrators to bypass* lets an admin skip
   the approval; turn it off if the approval must never be skipped. A release run fails in `preflight` until the
   environment exists with a required reviewer. Rehearsals use no environment (job `rehearsal-copy`, private
   packages only).
2. **Staging and rehearsal packages stay private.** GitHub creates a new package of a personal account as private,
   and a package linked to a repository does not inherit the repository's visibility. The first rehearsal creates
   `artex-staging*` and `artex-rehearsal*`; check under Packages that all ten are *Private* and never change that.
   Making a package public cannot be undone. The workflow refuses to push to, or copy through, a package that is
   anonymously readable.
3. Optional: under each staging package → Package settings → *Manage Actions access*, keep `mkilijanek/ARTEX` with
   the *Write* role (set automatically when the workflow creates the package).

## Running a release

```bash
VERSION=v0.9.0m
SHA=<full 40-digit SHA of the frozen RC>
git push origin "$SHA:refs/heads/release-candidate/$VERSION"

# 1. Rehearsal (any time before GO; publishes nothing)
gh workflow run release.yml -R mkilijanek/ARTEX --ref "release-candidate/$VERSION" \
  -f version="$VERSION" -f candidate_sha="$SHA" -f mode=rehearsal

# 2. Release (after the owner's GO for the RC)
gh workflow run release.yml -R mkilijanek/ARTEX --ref "release-candidate/$VERSION" \
  -f version="$VERSION" -f candidate_sha="$SHA" -f mode=release
```

Before the release run, `example-deployment/example.env` must set `ARTEX_VERSION=$VERSION` (checked by
`verify-config`).

In a release run, when every check has passed the run waits at `promote-images`:

1. Review the run summary and the artifacts: `release-manifest` (the five staged digests and the hash of
   `SHA256SUMS`), `verify-<image>` (trivy JSON, trivy and DB versions, the register gate, SBOM and provenance),
   and the `security-audit` jobs. Anything the RC checklist requires on the published digests can be run now on the
   staged ones (`docker pull ghcr.io/<owner>/artex-staging@sha256:…` with an account that can read the package).
2. Sign the verified digests: create the signed tag on the candidate with the release statement of this run as its
   message, and push it.

   ```bash
   RUN=<run id>
   gh run download "$RUN" -R mkilijanek/ARTEX -n release-manifest -D "rm-$RUN"
   scripts/release/release-statement.sh "$VERSION" "rm-$RUN/release-manifest.txt" > "$VERSION.statement"
   cat "$VERSION.statement"     # commit = $SHA; the five digests = the run summary
   git tag -s "$VERSION" "$SHA" -F "$VERSION.statement" && git push origin "$VERSION"
   ```

   `promote-images` requires an annotated tag on the candidate whose signature GitHub verifies and which verifies
   against `release-signers`, and whose message is exactly that statement. Otherwise the job fails and nothing is
   published (fix the tag, then re-run the job).
3. Approve the `release-publish` deployment. This is the publication GO.
4. After `publish-release`: `scripts/sign-release.sh "$VERSION" --upload` (docs/RELEASE-SIGNING.md). It recomputes
   the statement from the published Release and the public tags, requires it to equal the one signed in the tag,
   and attaches the statement and its signature to the Release.

Rejecting the deployment, or letting it time out, publishes nothing; the staged digests stay private.

**The signed tag must be pushed before the approval.** The tag binds the version to the digests of one run (its
message is that run's statement). If a release run cannot complete, re-run only the **failed jobs of the same run**:
the staged digests, the manifest and the signed statement stay valid. A **fresh run** rebuilds every image
(`no-cache`), which gives new digests that no longer match the statement in the existing tag, so `promote-images`
refuses it. Because a tag is never moved or deleted, a fresh run after the tag exists **forces a new version**
(the next patch, with a new signed tag).

## If something fails after the approval

The order inside `promote-images` is: version tags of all five images (each checked), then `latest-m` (each
checked; nothing is signed after the approval); `publish-release` follows. If a step fails after some public
tags exist:

- do **not** move or delete the git tag;
- if `latest-m` already moved, point it back to the previous release's digests
  (`docker buildx imagetools create -t ghcr.io/<owner>/<image>:latest-m ghcr.io/<owner>/<image>@<previous digest>`);
- leave or delete the incomplete GitHub Release draft, publish a short advisory note, and fix forward in the next
  patch version.

## Not covered

- **Fresh scan at run time.** The images are built with `pull` and `no-cache` from unpinned Debian/Python bases and
  scanned with a fresh trivy DB, so a HIGH or CRITICAL published between the RC freeze and the release run fails the
  register gate. Registering it changes the register, i.e. a new RC SHA. That is the fail-closed behaviour; plan for it.
- **Scanner version.** The workflow pins trivy 0.77.0. The v0.9.0m register was produced with trivy 0.52.2; the two
  versions report the panel's npm findings differently (0.77.0 lists packages bundled in npm, e.g. `cross-spawn`,
  where 0.52.2 lists `nodejs`), so the register must be reconciled under 0.77.0 before the release run.

- The register gate checks that each finding is *registered* for that image, not that its recorded disposition is
  still adequate; that judgement stays with the reviewer who approves the promotion.
- Staging packages keep every candidate's digests; delete old untagged versions by hand when no longer needed.
- **Public transparency log (owner acceptance item on #559).** The repository is public, so every attestation made
  by `attest-staged` is written to the public Sigstore transparency log at staging time: the staged digest, the
  repository, the workflow and the commit become public before the GO, for rehearsals too. It makes no image
  pullable, but it discloses that a candidate digest exists.
- The GitHub-side tag check (`verification.verified` from the API) runs only in a release run; the git-side check
  (`scripts/release/verify-release-tag.sh`) is tested in CI with real SSH-signed tags.
- `can_admins_bypass` on the environment lets an admin skip the approval; that is a repository setting.
