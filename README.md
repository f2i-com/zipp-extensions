# ZIPP Runtime Extensions (`f2i-com/zipp-extensions`)

Public **binary distribution catalogue and integration SDK** for the proprietary WebAssembly runtime extensions built by **Website Live Pty Ltd** (ABN `71 656 677 280`, ACN `656 677 280`; [f2i.com](https://f2i.com)) for **SoftN**, **FormLogic**, and **OAIY**.

> **Important Licensing Notice:** This repository is a **mixed-licence binary distribution and integration catalogue**, **not** an open-source distribution of the proprietary runtime implementations.
>
> - **Proprietary Runtime Binaries (`LicenseRef-ZIPP-Runtime-Proprietary`, Version 1.1):** Compiled WebAssembly packs published under GitHub Releases for `zipp-dotnet` (including optional VB6 support), `zipp-flash`, `zipp-android`, `zipp-ios`, `zipp-bi`, and `zipp-office` remain **private and proprietary to Website Live Pty Ltd (ABN 71 656 677 280, ACN 656 677 280)**. Public availability of compiled `.wasm` files does **not** make them open source or public domain. Their source repositories remain private. See [LICENSE-RUNTIMES.txt](LICENSE-RUNTIMES.txt) *(Version 1.1, effective 2026-12-09)*.
> - **Public SDK, Schemas & Verification Scripts (`Apache-2.0`):** The integration loader (`sdk/`), JSON schemas (`schemas/`), verification scripts (`scripts/`), and documentation (`docs/`) are Apache-2.0 licensed. See [LICENSE-SDK](LICENSE-SDK).
> - **ZIPP Core & SoftN Core (`Apache-2.0`):** Retain their existing Apache-2.0 licences and remain free for both commercial and non-commercial use.
> - **User Applications:** Software created by users retains its own ownership and licensing and may be sold or licensed independently without royalties, provided it does not involve unauthorised commercial use, embedding, or redistribution of the proprietary runtime binaries.

## Usage & Licensing Summary

| Usage | Licence |
| :--- | :--- |
| Developing personal applications in official SoftN or OAIY distributions | Free (non-commercial) |
| Educational development and testing | Free (non-commercial) |
| Offline caching, local serving & private non-commercial CI/CD | Permitted (unmodified) |
| Genuine internal commercial evaluation (non-production, **max 30 days, 1x per org**) | Free for 30 days |
| Commercial development outside genuine technical evaluation | Commercial licence (even during first 30 days) |
| Non-commercial public or production hosting | Separate licence required |
| Commercial hosting on FormLogic | Included in eligible paid plans |
| Commercial self-hosting (production) | Paid annual licence |
| Embedding in third-party commercial products | OEM licence (negotiated) |
| Redistributing or mirroring the proprietary runtime | Explicit prior written permission |
| Using ZIPP Core / SoftN Core commercially | Apache-2.0 (free) |

Commercial licensing, evaluation extensions, and redistribution permissions: **https://formlogic.com**

> **Immutability Note:** Earlier `0.0.1` draft archives and `Version 1.0` releases remain preserved unmodified with the embedded licence text published in their original archives. Licence Version 1.1 adds `ZIPP-Office` and `ZIPP-BI` to Section 1(d) and applies to newly published runtime releases carrying `licenseVersion: "1.1"` and `licenseSha256` in their signed `runtime-manifest.json`.

## Available Runtime Extensions

Compiled `.wasm` packs are published as **immutable GitHub Release ZIPs** (never committed to Git). Each runtime is versioned independently with its own tag prefix:

| Runtime ID | Tag Prefix | Input Formats | Status | Internal ZIPP Baseline |
| :--- | :--- | :--- | :--- | :--- |
| `zipp-dotnet` | `dotnet-vX.Y.Z` | `.exe`/`.dll` (`pe-managed`, optional lazy `vb6`, optional `zbc`) | Alpha / Experimental (documented subset) | Standalone CIL VM (optional ZBC via `zipp-vm`) |
| `zipp-flash` | `flash-vX.Y.Z` | `.swf` (`swf`, AVM1/AVM2), `.zbc` | Alpha / Experimental player runtime (decompiler/IDE excluded) | Pinned independently (`v0.0.48`) |
| `zipp-android` | `android-vX.Y.Z` | `.apk`, `.dex`, `.jar` | Alpha / Experimental (documented JVM/Android subset) | Pinned independently (`v0.0.48`) |
| `zipp-ios` | `ios-vX.Y.Z` | Unencrypted authorized `.ipa` / Mach-O ARM64 | **Alpha / Experimental** (`experimental: true`, requires opt-in) | Standalone ARM64 interpreter |
| `zipp-bi` | `bi-vX.Y.Z` | PBIP/PBIR/TMDL ZIP (`pbip-zip`), FormLogic native (`bi-native`), inspect-only `pbix`/`pbit` | Alpha / Experimental (documented DAX/M/PBIR subset) | Standalone Rust/WASM BI runtime (`xdb-sqlite` v0.1.4 on native/WASI) |
| `zipp-office` | `office-vX.Y.Z` | VBA (`vba-source`, `vba-project`, `vba-project-bin`), Access (`access-bundle`, `.mdb`, `.accdb`, lazy `access`), Excel (`.xlsx`, `.xlsm`, `.xlsb`, `.xls`, lazy `excel`) | Alpha / Experimental (documented VBA/Access/Excel subset) | Standalone Rust/WASM Office runtime (`xdb-sqlite` v0.1.4) |

> All runtimes are currently early alpha (`0.0.x`). No runtime claims arbitrary compatibility with all Windows EXEs, Flash SWFs, Android APKs, or iOS IPAs. See [docs/compatibility.md](docs/compatibility.md).

## Release Asset Layout

Every release tag (e.g. `dotnet-v0.0.2`) attaches the **standalone compiled WebAssembly binaries** right on the release page alongside the **verified atomic `.zip` pack** (which preserves relative `pkg/` and `adapters/` folder layouts):

- **`*.wasm` & `*.wasm.br`** — directly inspectable compiled WebAssembly modules (raw + Brotli-11, e.g. `zipp_dotnet_wasm_bg.wasm`, `zipp_vb6_wasm_bg.wasm`, `zipp_flash_wasm_bg.wasm`, `zipp_android_wasm_bg.wasm`, `zipp_ios_wasm_bg.wasm`, `zipp_bi_wasm_bg.wasm`, `zipp_vba_wasm_bg.wasm`, `zipp_access_wasm_bg.wasm`, `zipp_excel_wasm_bg.wasm`)
- **`LICENSE.txt` & `THIRD-PARTY-NOTICES.txt`** — canonical `LicenseRef-ZIPP-Runtime-Proprietary` terms (v1.1 for new packs; v1.0 for earlier packs) and Cargo crate notices
- **`zipp-<short>-<version>.zip`** — deterministic atomic runtime pack (JS glue, adapter, Worker/renderer host, `.wasm`, `.wasm.br`, `runtime-manifest.json`, `LICENSE.txt`, `THIRD-PARTY-NOTICES.txt`) used by SoftN / `verify-pack.mjs`
- **`runtime-manifest.json`** — exact copy of the pack's distribution manifest (includes `licenseVersion` and `licenseSha256`)
- **`runtime-manifest.sig`** — detached Ed25519 signature over the exact UTF-8 bytes of `runtime-manifest.json`
- **`sbom.json`** — CycloneDX 1.5 dependency SBOM
- **`SHA256SUMS`** — SHA-256 digests covering every release asset (`.wasm`, `.wasm.br`, `.zip`, notices, manifest, signature, SBOM)
- **`release-notes.md`** — asset table, sizes, copy-paste embed code, internal engine pins, and licensing notice

## Quick Embed Code

> **Same-origin requirement:** Browsers require Web Workers and `wasm-bindgen` relative ES module imports (`./pkg/...`) to be served from your own origin with `Content-Type: application/wasm` (not hotlinked directly from GitHub Releases). Stage the verified pack into `/runtime/extensions/<runtimeId>/<version>/` using SoftN's sync script or by extracting the verified `.zip`.

### 1. Stage Verified Packs (SoftN)

```bash
node packages/@softn/container/scripts/sync-extension-assets.mjs \
  --profile extended --runtime zipp-dotnet,zipp-flash,zipp-android --require-signature
```

### 2. HTML / JavaScript Embed via `@softn/container`

```html
<div id="app" style="width: 100%; height: 600px;"></div>
<script type="module">
  import { mountSoftNContainer } from '@softn/container';

  const host = document.getElementById('app');
  const container = await mountSoftNContainer(host, {
    source: '/apps/my-app.softn', // declares applicationRuntime.id in manifest.json
    extensionRuntime: {
      hostKind: 'softn',                  // 'softn' | 'oaiy' (free local dev/test)
      usageMode: 'personal-noncommercial', // or 'commercial-evaluation' (30d max) / 'commercial-production'
      requireLicenseAcceptance: true,     // shows interactive Licence v1.0 dialog & stores SHA-256 acceptance
      // For commercial use beyond 30-day evaluation or any public/production hosting:
      // entitlementToken: '<signed Ed25519 token from https://formlogic.com>',
    },
  });
</script>
```

### 3. Standalone Same-Origin Adapter Embed (`sdk/runtime-loader.js`)

```html
<div id="viewport" style="width: 800px; height: 600px;"></div>
<script type="module">
  import {
    evaluateRuntimeEntitlement,
    loadSameOriginAdapter,
  } from './sdk/runtime-loader.js';

  const baseUrl = '/runtime/extensions/zipp-flash/0.0.2/';
  const manifest = await fetch(`${baseUrl}runtime-manifest.json`).then((r) => r.json());

  const decision = await evaluateRuntimeEntitlement({
    runtimeId: manifest.runtimeId,
    hostKind: 'softn',
    usageMode: 'personal-noncommercial',
    licensing: manifest.licensing,
  });
  if (!decision.allowed) throw new Error(decision.reason);

  const adapter = await loadSameOriginAdapter(baseUrl, manifest);
  const controller = new AbortController();
  await adapter.mount({
    target: document.getElementById('viewport'),
    baseUrl,
    sessionId: 'demo-1',
    appId: 'my-swf-app',
    hostKind: 'softn',
    effectiveCapabilities: [],
    networkAllowlist: [],
    limits: manifest.resourceDefaults,
    storage: { namespace: 'demo:my-swf-app', appId: 'my-swf-app', persist: false, maxBytes: 0 },
    signal: controller.signal,
    logger: console,
  });

  const bytes = new Uint8Array(await fetch('/movies/demo.swf').then((r) => r.arrayBuffer()));
  await adapter.load({ entry: 'demo.swf', name: 'demo.swf', bytes, format: 'swf' });
  await adapter.start();
</script>
```

For `zipp-dotnet` (`.exe`/`.dll` `pe-managed` or `vb6`), `zipp-android` (`.apk`/`.dex`/`.jar`), `zipp-bi` (`pbip-zip` or `bi-native` analytics dashboards), `zipp-office` (VBA modules, Access databases/bundles, and Excel `.xlsx`/`.xlsm`/`.xlsb`/`.xls` workbooks), or experimental `zipp-ios` (unencrypted `.ipa`/Mach-O ARM64, requires `allowExperimental: true`), see each release page's tailored embed snippet or [docs/integration.md](docs/integration.md).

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
