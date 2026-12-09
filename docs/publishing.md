# Publishing, Secrets & Key Rotation Runbook

## One-Time Owner Setup (Before First Public Release)

1. **Approve legal licence terms:** Verify [../LICENSE-RUNTIMES.txt](../LICENSE-RUNTIMES.txt) (currently **Version 1.0**, effective `2026-12-09`) and each runtime's generated `THIRD-PARTY-NOTICES.txt`. When updating the licence in future, never mutate already-published immutable release tags (`0.0.1`, etc.); publish a new SemVer tag whose signed `runtime-manifest.json` records the updated `licenseVersion` and exact `licenseSha256` of `LICENSE.txt` (verified with `verify-pack.mjs --require-license-digest`).
2. **Generate independent Ed25519 key pairs** (offline on a trusted workstation — never commit private keys):
   ```bash
   # Release-signing key (signs runtime-manifest.json & registry.json)
   node scripts/sign-artifact.mjs keygen \
     --key-id zipp-ext-release-2026-1 \
     --purpose release-signing \
     --out-private /secure/vault/zipp-ext-release-2026-1.pem \
     --out-public /tmp/release-pub.json

   # Entitlement-signing key (separate! stays in FormLogic licensing server)
   node scripts/sign-artifact.mjs keygen \
     --key-id zipp-ext-entitlement-2026-1 \
     --purpose commercial-entitlement \
     --out-private /secure/vault/zipp-ext-entitlement-2026-1.pem \
     --out-public /tmp/entitlement-pub.json
   ```
3. **Commit public keys ONLY:** Copy `publicKeyBase64Url` into `trusted-keys.json` (status `"active"`) in `f2i-com/zipp-extensions` and into SoftN's `extensions.lock.json`.
4. **Configure GitHub App or fine-grained PAT** scoped **only** to `f2i-com/zipp-extensions` with:
   - `Contents: Read and write` (for GitHub Release upload and registry update branch push)
   - `Pull requests: Read and write` (for automated registry update PRs)
5. **Create protected GitHub Environment `extensions-release`** (with required owner reviewers) in each private repository (`zipp-dotnet`, `zipp-flash`, `zipp-android`, `zipp-ios`, `zipp-bi`, `zipp-office`), and store secrets inside that environment **only** (never repository-wide for untrusted PR jobs):
   - `ZIPP_EXTENSIONS_PUBLISH_TOKEN` — fine-grained PAT or GitHub App token scoped to `f2i-com/zipp-extensions`
   - `ZIPP_EXT_SIGNING_PRIVATE_KEY` — PKCS8 PEM of the active Ed25519 release-signing key
   - `ZIPP_EXT_SIGNING_KEY_ID` — e.g. `zipp-ext-release-2026-1` (may be stored as an environment variable instead of secret)

## 4-Stage Release Pipeline (Each Private Repo)

Push a standard SemVer `v*` tag (e.g. `git tag v0.0.1 && git push origin v0.0.1`) on any of the private runtime repos (`zipp-dotnet`, `zipp-flash`, `zipp-android`, `zipp-ios`, `zipp-bi`, `zipp-office`), or run `publish-extension.yml` manually via `workflow_dispatch` (`dry_run: true` by default). No GitHub Release is created on the private repo — only on `f2i-com/zipp-extensions` under `<short>-v<version>` (`dotnet-v0.0.1`, `flash-v0.0.1`, `android-v0.0.1`, `ios-v0.0.1`, `bi-v0.1.0`, `office-v0.0.1`).

1. **Stage 1 (`build-and-test`, `permissions: contents: read`):** Exact checkout SHA validation, SemVer input validation (no shell interpolation of untrusted inputs), locked Rust/WASM build, unit/security/size tests.
2. **Stage 2 (`package-and-scan`, `permissions: contents: read`):** Allowlist staging, per-pack `LICENSE.txt`, Cargo.lock-derived `THIRD-PARTY-NOTICES.txt` + `sbom.json`, `runtime-manifest.json`, deterministic ZIP archive, `SHA256SUMS`, forbidden-path/secret scan, round-trip verification. Uploads verified build artifact only.
3. **Stage 3 (`sign-and-publish`, `environment: extensions-release`):** Downloads only the verified Stage 2 artifact, recomputes SHA-256 digests, signs exact UTF-8 `runtime-manifest.json` -> `runtime-manifest.sig`, verifies tag immutability (refuses if release tag already exists with different bytes), creates a **draft** GitHub Release on `f2i-com/zipp-extensions` (always `--prerelease` for `zipp-ios` and any `-` prerelease tag), verifies every uploaded asset, and promotes out of draft automatically on signed `v*` tag pushes (or on manual dispatch when `publish_draft=true`). Unsigned builds remain as drafts pending signing-key setup.
4. **Stage 4 (`registry-pr`, `environment: extensions-release`):** Opens a serialized Pull Request against `f2i-com/zipp-extensions` running `scripts/update-registry.mjs` (bumps `sequence`, signs `registry.sig`, preserves prior versions) so `.github/workflows/verify.yml` runs before merging.

## Key Rotation & Emergency Revocation

- **Routine rotation:** Add the new key (`zipp-ext-release-2027-1`, `status: "active"`) to `trusted-keys.json` and SoftN `extensions.lock.json` **before** flipping `ZIPP_EXT_SIGNING_PRIVATE_KEY` in the private repos. Keep the prior key `"active"` for validating older immutable packs until retired.
- **Compromised key revocation:** Move the compromised `keyId` to `revokedKeys[]` and set `status: "revoked"` in `trusted-keys.json` and SoftN `extensions.lock.json`, re-sign `registry.json` with the new active key, increment `sequence`, and list any untrusted releases in `revokedReleases[]`.
- **Rollback in SoftN:** Edit `extensions.lock.json` to pin the previous known-good version and exact digests (`archiveSha256`, `manifestSha256`), then re-run `sync-extension-assets.mjs`.
