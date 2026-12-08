# ZIPP Runtime Extensions (`f2i-com/zipp-extensions`)

Public **binary distribution catalogue and integration SDK** for the proprietary WebAssembly runtime extensions built by **f2i.com** for **SoftN**, **FormLogic**, and **OAIY**.

> **Important Licensing Notice:** This repository is a **mixed-licence binary distribution and integration catalogue**, **not** an open-source distribution of the proprietary runtime implementations.
>
> - **Proprietary Runtime Binaries (`LicenseRef-ZIPP-Runtime-Proprietary`):** Compiled WebAssembly packs published under GitHub Releases for `zipp-dotnet` (including optional VB6 support), `zipp-flash`, `zipp-android`, and `zipp-ios` remain **private and proprietary to f2i.com**. Public availability of compiled `.wasm` files does **not** make them open source or public domain. Their source repositories remain private. See [LICENSE-RUNTIMES.txt](LICENSE-RUNTIMES.txt) *(draft pending final owner sign-off before public distribution)*.
> - **Public SDK, Schemas & Verification Scripts (`Apache-2.0`):** The integration loader (`sdk/`), JSON schemas (`schemas/`), verification scripts (`scripts/`), and documentation (`docs/`) are Apache-2.0 licensed. See [LICENSE-SDK](LICENSE-SDK).
> - **ZIPP Core & SoftN Core (`Apache-2.0`):** Retain their existing Apache-2.0 licences and remain free for both commercial and non-commercial use.
> - **User Applications:** Software created by users retains its own ownership and licensing. Running an application on a proprietary runtime does not impose proprietary licensing on user code.

## Usage & Licensing Summary

| Usage | Licence |
| :--- | :--- |
| Developing personal applications in SoftN | Free (non-commercial) |
| Developing personal applications in OAIY | Free (non-commercial) |
| Educational development and testing | Free (non-commercial) |
| Limited internal commercial evaluation | Permitted (non-production; licence required before production) |
| Commercial development and testing | Commercial licence |
| Commercial hosting on FormLogic | Included in eligible paid plans |
| Commercial self-hosting | Separate paid licence |
| Embedding in third-party commercial products | OEM licence |
| Redistributing the proprietary runtime | Explicit written permission required |

Commercial licensing: **https://formlogic.com**

## Available Runtime Extensions

Compiled `.wasm` packs are published as **immutable GitHub Release ZIPs** (never committed to Git). Each runtime is versioned independently with its own tag prefix:

| Runtime ID | Tag Prefix | Input Formats | Status | Internal ZIPP Baseline |
| :--- | :--- | :--- | :--- | :--- |
| `zipp-dotnet` | `dotnet-vX.Y.Z` | `.exe`/`.dll` (`pe-managed`, optional lazy `vb6`, optional `zbc`) | Alpha / Experimental (documented subset) | Standalone CIL VM (optional ZBC via `zipp-vm`) |
| `zipp-flash` | `flash-vX.Y.Z` | `.swf` (`swf`, AVM1/AVM2), `.zbc` | Alpha / Experimental player runtime (decompiler/IDE excluded) | Pinned independently (`v0.0.48`) |
| `zipp-android` | `android-vX.Y.Z` | `.apk`, `.dex`, `.jar` | Alpha / Experimental (documented JVM/Android subset) | Pinned independently (`v0.0.48`) |
| `zipp-ios` | `ios-vX.Y.Z` | Unencrypted authorized `.ipa` / Mach-O ARM64 | **Alpha / Experimental** (`experimental: true`, requires opt-in) | Standalone ARM64 interpreter |

> All runtimes are currently early alpha (`0.0.x`). No runtime claims arbitrary compatibility with all Windows EXEs, Flash SWFs, Android APKs, or iOS IPAs. See [docs/compatibility.md](docs/compatibility.md).

## Release Asset Layout

Every release tag (e.g. `dotnet-v0.0.1`) attaches:

- `zipp-<short>-<version>.zip` — verified runtime pack (adapter, Worker/renderer glue, raw `.wasm`, Brotli `.wasm.br`, `runtime-manifest.json`, `LICENSE.txt`, `THIRD-PARTY-NOTICES.txt`)
- `SHA256SUMS` — SHA-256 digests of the release assets
- `runtime-manifest.json` — exact copy of the pack's distribution manifest
- `runtime-manifest.sig` — detached Ed25519 signature over the exact UTF-8 bytes of `runtime-manifest.json` (when signing key is provisioned)
- `release-notes.md` — compatibility, sizes, internal engine pins, and licensing notice

## Quick Verification (Zero Dependencies, Node >= 24)

```bash
# Verify registry schema, sequence, licensing metadata, and clean git tree
node scripts/verify-registry.mjs --check-tree

# Verify a downloaded runtime pack ZIP (and optional signature + SHA256SUMS)
node scripts/verify-pack.mjs zipp-dotnet-0.0.1.zip \
  --sig runtime-manifest.sig \
  --trusted-keys trusted-keys.json \
  --sums SHA256SUMS \
  --require-signature

# Run repository contract tests (Ed25519 signing, tamper rejection, entitlement checks)
node --test scripts/verify.test.mjs
```

## Documentation

- [Integration Guide](docs/integration.md)
- [Licensing & Entitlements](docs/licensing.md)
- [Compatibility & Supported Subsets](docs/compatibility.md)
- [Security & Trust Model](docs/security.md)
- [Publishing & Key Rotation Runbook](docs/publishing.md)
