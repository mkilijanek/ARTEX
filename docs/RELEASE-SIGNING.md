# Signed releases

From v0.8.2m a release carries a signed statement made with the maintainer's SSH signing key, the
key git uses for signed tags. The statement names the tag's commit, the checksum of the release's
`SHA256SUMS` and the digest of every container image of the release:

```
artex-release-statement v1
repo: mkilijanek/ARTEX
tag: v0.8.2m
commit: <40 hex>
SHA256SUMS: sha256:<64 hex>
image: ghcr.io/mkilijanek/artex@sha256:<64 hex>
image: ghcr.io/mkilijanek/artex-runner@sha256:<64 hex>
image: ghcr.io/mkilijanek/artex-worker@sha256:<64 hex>
image: ghcr.io/mkilijanek/artex-egress-proxy@sha256:<64 hex>
image: ghcr.io/mkilijanek/artex-signal@sha256:<64 hex>
```

From v0.9.0m the statement also names the Signal sidecar image (`artex-signal`); earlier statements list four images.

The release has two extra assets, `<tag>.statement` and `<tag>.statement.sig`. The images themselves
are not signed in the registry; they are bound by digest, so pull by the digest from the statement.
The public key is `release-signers` in this repository (`ssh-keygen` allowed-signers format, namespace
`artex-release`).

## Verify

```bash
TAG=v0.8.2m
gh release download $TAG --repo mkilijanek/ARTEX --pattern "$TAG.statement*" --pattern SHA256SUMS
# release-signers from a source you trust: your checkout, or the tag itself
git show $TAG:release-signers > release-signers

ssh-keygen -Y verify -f release-signers -I 10347676+mkilijanek@users.noreply.github.com \
  -n artex-release -s $TAG.statement.sig < $TAG.statement          # Good "artex-release" signature

grep "^SHA256SUMS:" $TAG.statement                                 # must equal: sha256sum SHA256SUMS
sha256sum -c SHA256SUMS --ignore-missing                           # the downloaded archives
docker pull ghcr.io/mkilijanek/artex@sha256:<digest from the statement>
git verify-tag $TAG                                                # needs the key in allowed_signers
```

`git show $TAG:release-signers` works only for releases that contain the file; for older tags take it
from `main`. A key change would show up as a change of this file, which has a code owner.

## Before tagging a release (maintainer)

- [ ] **Security audit green on the exact release candidate. Required before the tag** (owner decisions on #555,
  option A, and on #556 of 2026-12-25 and 2026-12-26). Run the `security-audit` workflow by hand on the commit you are
  about to tag, naming both the tag and that commit:

  ```
  SHA=<full 40-digit SHA of the candidate commit>
  git push origin "$SHA:refs/heads/release-candidate/vX.Y.Zm"   # or any branch whose head is exactly $SHA
  gh workflow run security-audit.yml -R mkilijanek/ARTEX --ref release-candidate/vX.Y.Zm \
    -f release_candidate=vX.Y.Zm -f candidate_sha="$SHA"
  ```

  - Every job (`audit-go`, `audit-npm`, `audit-python`) first checks that it audits exactly `candidate_sha` and fails
    closed otherwise (the ref moved, a short or missing SHA, a SHA without a candidate). A hand-dispatched
    `release_candidate` without `candidate_sha` is refused.
  - All three jobs must succeed on that SHA. A failure, a scanner error, a cancelled or missing run means no tag.
  - Exceptions in an `osv-scanner.toml` are validated for this candidate: an entry recorded for another release, an
    expired entry, or an entry whose release is older than an existing `v*m` tag lapses and fails the run. An entry
    recorded for the candidate itself (`release=vX.Y.Zm`, before the tag exists) is applied only for this run's
    commit, and only while every existing `v*m` tag is an ancestor of it and older than the candidate.
  - Pull request and weekly runs show such an entry as **PENDING**. The owner accepts PENDING for those runs under
    the fail-closed conditions above, but **PENDING is not release authorization**. Only the candidate run above
    validates the entry for the release.
  - **Record the run URL and the exact SHA in the release checklist issue (#559 for v0.9.0m)** before you create the
    tag. Until a later change automates it, that record is the evidence that the pre-tag run happened: nothing in
    `release.yml` checks for the earlier candidate run yet (automated verification is deferred until after v0.9.0m).
  - Keep the helper branch until the release run has finished: `release.yml` is dispatched from it
    (docs/release/RELEASE-PROCESS.md). `release.yml` still runs its own audit of the candidate commit (B14); that
    release-time audit is mandatory and independent of the pre-tag run, and nothing is promoted or published unless
    it passes (option B).

## Signing a release (maintainer)

From v0.9.0m the release workflow stages, verifies and then promotes the artifacts by digest after the owner's
approval (docs/release/RELEASE-PROCESS.md). The owner signs the statement **before** the approval, as the message of
the signed release tag (`scripts/release/release-statement.sh` on the run's `release-manifest`); `promote-images`
refuses to copy anything unless that tag verifies and its message names exactly the verified digests. After its
`publish-release` job has finished, the script below recomputes the statement from the public release, requires it to
equal the one signed in the tag, and attaches the statement and its signature to the Release:

```bash
scripts/sign-release.sh v0.8.2m --upload
```

The script writes the statement, signs it with `~/.ssh/id_ed25519` through `ssh-keygen -Y sign` (the key is
used, never read or uploaded), checks the signature against `release-signers` and attaches both files
to the release. `ARTEX_SIGNING_KEY` and `ARTEX_SIGNING_IDENTITY` override the key and the identity.
Create tags with `git tag -s`; `git verify-tag` should say Good before the release is built.

Not covered: the key is one person's key, with no CI involvement, so a release is signed only when
the maintainer runs the script; a leaked key is not revocable by a transparency log (Sigstore keyless
signing in CI would add that).
