# Security & Trust Model

## Supply-Chain Integrity

1. **Detached Ed25519 signatures:** `registry.json` (`registry.sig`) and `runtime-manifest.json` (`runtime-manifest.sig`) are signed over their **exact raw UTF-8 bytes** before parsing (`base64url` unpadded).
2. **Pinned public keys:** Release-signing public keys are pinned in `trusted-keys.json` and SoftN's `extensions.lock.json`. Signing private keys live strictly in protected CI signing environments — never committed, never shared with untrusted PR jobs.
3. **Immutable releases:** Once tagged (`dotnet-vX.Y.Z`, `flash-vX.Y.Z`, `android-vX.Y.Z`, `ios-vX.Y.Z`, `bi-vX.Y.Z`, `office-vX.Y.Z`), release bytes are never mutated. Fixes require a new SemVer tag.
4. **Monotonic rollback defense:** `registry.json` carries a monotonic integer `sequence`. Online updates refuse regressions (`sequence < minSequence`). Security revocations are listed in `revokedReleases[]` and `trusted-keys.json` `revokedKeys[]`. Offline builds rely on exact SHA-256 digests in `extensions.lock.json` (trade-off: offline environments do not observe new revocations until re-synced).
5. **Archive hardening:** `verify-pack.mjs` and SoftN's `sync-extension-assets.mjs` reject path traversal (`..`), absolute paths, backslashes, non-UTF-8 entry names, symlinks, encrypted entries, duplicate names, case-insensitive collisions, unexpected unlisted files, excessive entry counts (>256), oversize files (>64 MiB), total expanded size (>128 MiB), and compression ratio bombs (>200x).
6. **Zero private source disclosure:** Explicit allowlist packaging + post-pack forbidden-path scanning rejects `.rs`, `Cargo.toml`, `Cargo.lock`, `src/`, `crates/`, `.git/`, `.map`, `.pdb`, `.pem`, `.key`, private test corpora, compilers, and secret patterns.

## Runtime Isolation

- Verified adapters/renderers are trusted host-side code; guest binaries (`.exe`, `.swf`, `.apk`, `.ipa`) are **untrusted input**.
- Every runtime executes with default-deny capabilities (`capabilities.defaultGranted: []`).
- Effective capabilities = `appRequest ∩ runtimeSupported ∩ hostPolicy ∩ userConsent`. Commercial entitlement **never** widens sandbox capabilities.
- Dedicated Web Workers isolate guest CPU execution across all six proprietary runtimes (`zipp-dotnet`, `zipp-android`, `zipp-ios`, `zipp-bi`, `zipp-office`, and `zipp-flash` ≥ `0.0.3` via `worker-with-canvas-host`, transferring binary DrawLists to a zero-WASM host Canvas 2D renderer), backed by external host watchdogs, step/fuel limits, memory ceilings, and storage quotas. Earlier `zipp-flash` releases (`0.0.1`–`0.0.2`) drove a main-thread Canvas 2D player (`hybrid-worker-pending`).
- Persistence is namespaced by `tenantId / userId / appId / runtimeId`. Guests cannot address another tenant's keys.
- Closed Shadow DOM is treated as a presentation boundary, not a security boundary.
- Server-side native execution fallback is prohibited.
