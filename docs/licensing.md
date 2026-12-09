# Licensing & Commercial Entitlements

**Canonical Proprietary Runtime Licence:** [../LICENSE-RUNTIMES.txt](../LICENSE-RUNTIMES.txt) — **`LicenseRef-ZIPP-Runtime-Proprietary`**, **Version 1.1** (Effective Date: **2026-12-09**; Licensor: **Website Live Pty Ltd**, ABN `71 656 677 280`, ACN `656 677 280`; official website: `https://f2i.com`; governed by the laws of New South Wales, Australia, subject to mandatory legal protections including the Australian Consumer Law and *Copyright Act 1968* (Cth) s.47H).

> **Legal Transition Note:** Earlier `0.0.1` draft archives and `Version 1.0` release archives (`dotnet-v0.0.2`, `flash-v0.0.3`, `android-v0.0.2`, `ios-v0.0.1`) are immutable and preserved unmodified with the licence file embedded at publication time. Version 1.1 adds `ZIPP-Office` and `ZIPP-BI` to Section 1(d) and governs new runtime pack releases that embed Version 1.1 and stamp `"licenseVersion": "1.1"` and `"licenseSha256"` inside their signed `runtime-manifest.json`. Licence updates do not retrospectively alter grants for earlier unmodified immutable releases unless a user upgrades or expressly accepts the new version.

## Licence Separation

| Component | Identifier | Licence File |
| :--- | :--- | :--- |
| ZIPP Core (`f2i-com/zipp.org`) | `Apache-2.0` | Upstream `LICENSE-APACHE` |
| SoftN Core (`f2i-com/softn.com`) | `Apache-2.0` | Upstream `LICENSE` |
| `zipp-extensions` SDK, schemas, scripts, docs | `Apache-2.0` | [LICENSE-SDK](../LICENSE-SDK) |
| Compiled runtime packs (`zipp-dotnet`, `zipp-flash`, `zipp-android`, `zipp-ios`, `zipp-bi`, `zipp-office`) | `LicenseRef-ZIPP-Runtime-Proprietary` (`1.1`, earlier packs `1.0`) | [LICENSE-RUNTIMES.txt](../LICENSE-RUNTIMES.txt) & per-pack `LICENSE.txt` |
| Third-party open-source crates compiled into packs | Per-crate SPDX | Per-pack `THIRD-PARTY-NOTICES.txt` |
| User-created applications | User's own licence | Unencumbered; royalty-free independent sale without runtime bundling |

## Commercial Model

| Tier | Pricing | Scope |
| :--- | :--- | :--- |
| **Developer Licence** | **Free** | Personal, educational, and non-commercial development, caching, local serving, private CI/CD, and offline testing inside official SoftN and OAIY distributions (including Licensor-operated browser-based dev environments). |
| **Commercial Evaluation Licence** | **Free for 30 days** | Single non-restarting organisation-wide period for genuine internal, non-production technical evaluation only (commercial development outside evaluation requires a licence even during the first 30 days; extensions in writing only). |
| **FormLogic Hosted Licence** | **Included in eligible paid plans** | Commercial production hosting through FormLogic (`https://formlogic.com`). Authorised end users accessing deployed apps need no separate runtime licence (Section 6.1). |
| **Commercial Self-Hosted Licence** | **Paid annual licence** | Production deployment on customer-owned or customer-controlled infrastructure. |
| **OEM & Redistribution Licence** | **Negotiated pricing** | Embedding in third-party commercial products, hosting platforms, and authorised runtime redistribution. |

## Manifest Licensing Metadata

Every `runtime-manifest.json` (and new `registry.json` / `extensions.lock.json` entries) carries:

```json
{
  "license": "LicenseRef-ZIPP-Runtime-Proprietary",
  "licenseVersion": "1.1",
  "licenseSha256": "<64-char lowercase SHA-256 of packaged LICENSE.txt>",
  "licensing": {
    "licensor": "Website Live Pty Ltd",
    "nonCommercialDevelopment": true,
    "commercialEvaluationPermitted": true,
    "commercialEvaluationDays": 30,
    "publicHostingRequiresLicense": true,
    "permittedDevelopmentHosts": ["softn", "oaiy"],
    "commercialLicenseRequired": true,
    "commercialLicensingUrl": "https://formlogic.com",
    "licenseUrl": "https://github.com/f2i-com/zipp-extensions/blob/main/LICENSE-RUNTIMES.txt",
    "redistributionRequiresPermission": true,
    "sourceAvailable": false,
    "userCodeUnencumbered": true
  }
}
```

`verify-pack.mjs` and SoftN's `sync-extension-assets.mjs` verify that when `licenseSha256` is present, it matches the exact SHA-256 digest of `LICENSE.txt` inside the signed archive.

## Usage Matrix

| Usage | Licence | Entitlement Token Required? |
| :--- | :--- | :--- |
| Developing personal applications locally in SoftN | Free | No (licence acceptance + notice bar) |
| Developing personal applications locally in OAIY | Free | No (licence acceptance + notice bar) |
| Educational local development and testing | Free | No (licence acceptance + notice bar) |
| Internal commercial evaluation in SoftN / OAIY (max 30 days, non-prod) | Free for 30 days | No (licence acceptance + warning notice; licence required before any commercial use beyond 30 days) |
| Commercial development and testing beyond 30 days | Commercial licence | Yes |
| Non-commercial public or production hosting | Separate licence | Explicit written authorisation / token |
| Commercial hosting on FormLogic | Included in eligible paid plans | Enforced server-side + optional token |
| Commercial self-hosting (production) | Paid annual licence | Yes (domain-bound where applicable) |
| Embedding in third-party commercial products | OEM licence | Yes |
| Redistributing or mirroring the proprietary runtime | Explicit written permission | Separate agreement required |
| Commercial use of Apache-2.0 ZIPP Core / SoftN Core alone | Apache-2.0 (free) | Never |

## Licence Acceptance Records (SoftN & OAIY)

SoftN (`@softn/container`) and the public loader SDK (`sdk/runtime-loader.js`) provide interactive licence acceptance recording before running or installing a proprietary runtime extension. Each accepted record captures:

- `runtimeId` and `runtimeVersion`
- `hostKind` (`softn`, `oaiy`, `formlogic`, `self-hosted`, `oem`)
- `license` (`LicenseRef-ZIPP-Runtime-Proprietary`)
- `licenseVersion` (e.g. `"1.0"`)
- `licenseSha256` (exact SHA-256 of the accepted `LICENSE.txt` bytes)
- `acceptedAt` (ISO-8601 UTC timestamp)
- `usageMode` and optional `commercialRequested` flag

When a newer runtime pack updates `licenseVersion` or `licenseSha256`, `isLicenseAcceptanceValid` / `isExtensionLicenseAccepted` invalidates the older acceptance record so the host prompts again rather than assuming acceptance of modified terms. Commercial accounts should additionally persist acceptance server-side.

## Signed Commercial Entitlement Tokens

- Independent Ed25519 key pair (`entitlementKeys[]` in `trusted-keys.json`), completely separate from release-signing keys.
- Schema: [../schemas/entitlement-token.schema.json](../schemas/entitlement-token.schema.json).
- Signs exact UTF-8 JSON bytes (`payloadBase64Url`) with Ed25519 (`base64url` unpadded signature).
- Validated claims: `tokenVersion`, `iss`, `aud`, `licenseId`, `customerId`, `licenseIdentifier` (`LicenseRef-ZIPP-Runtime-Proprietary`), `usageClass`, `allowedRuntimes`, optional `allowedModules`, optional normalized `allowedDomains` (exact host or single-level `*.example.com`), `nbf`, `iat`, `exp`, and bounded `offlineGraceSeconds` (max 30 days, only honored when `offline: true`).
- **Important security boundary:** Client-side WASM entitlement checks and local licence acceptance records provide clear notice and compliance evidence, not unbreakable DRM. Authoritative commercial enforcement for FormLogic occurs in authenticated server-side publish/deploy flows. Entitlements **never** grant extra sandbox capabilities.
- Standard Apache-2.0 SoftN web and `legacy-ui` containers are **never** gated by proprietary entitlements.
