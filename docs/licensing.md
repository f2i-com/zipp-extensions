# Licensing & Commercial Entitlements

> **Draft Notice:** Technical licensing infrastructure is implemented here. Final legally binding licence text in [../LICENSE-RUNTIMES.txt](../LICENSE-RUNTIMES.txt) must be approved by the project owner (`f2i.com`) before public distribution.

## Licence Separation

| Component | Identifier | Licence File |
| :--- | :--- | :--- |
| ZIPP Core (`f2i-com/zipp.org`) | `Apache-2.0` | Upstream `LICENSE-APACHE` |
| SoftN Core (`f2i-com/softn.com`) | `Apache-2.0` | Upstream `LICENSE` |
| `zipp-extensions` SDK, schemas, scripts, docs | `Apache-2.0` | [LICENSE-SDK](../LICENSE-SDK) |
| Compiled runtime packs (`zipp-dotnet`, `zipp-flash`, `zipp-android`, `zipp-ios`) | `LicenseRef-ZIPP-Runtime-Proprietary` | [LICENSE-RUNTIMES.txt](../LICENSE-RUNTIMES.txt) & per-pack `LICENSE.txt` |
| Third-party open-source crates compiled into packs | Per-crate SPDX | Per-pack `THIRD-PARTY-NOTICES.txt` |
| User-created applications | User's own licence | Unencumbered by runtime licence |

## Manifest Licensing Metadata

Every `runtime-manifest.json`, `registry.json` entry, and consumer `extensions.lock.json` entry carries:

```json
{
  "license": "LicenseRef-ZIPP-Runtime-Proprietary",
  "licensing": {
    "nonCommercialDevelopment": true,
    "commercialEvaluationPermitted": true,
    "permittedDevelopmentHosts": ["softn", "oaiy"],
    "commercialLicenseRequired": true,
    "commercialLicensingUrl": "https://formlogic.com",
    "redistributionRequiresPermission": true,
    "sourceAvailable": false,
    "userCodeUnencumbered": true
  }
}
```

## Usage Matrix

| Usage | Licence | Entitlement Token Required? |
| :--- | :--- | :--- |
| Developing personal applications in SoftN | Free | No (notice shown) |
| Developing personal applications in OAIY | Free | No (notice shown) |
| Educational development and testing | Free | No (notice shown) |
| Limited internal commercial evaluation (SoftN / OAIY, non-production) | Free evaluation | No (warning notice shown; licence required before production) |
| Commercial development and testing | Commercial licence | Yes |
| Commercial hosting on FormLogic | Included in eligible paid plans | Enforced server-side + optional token |
| Commercial self-hosting | Separate paid licence | Yes (domain-bound where applicable) |
| Embedding in third-party commercial products | OEM licence | Yes |
| Redistributing the proprietary runtime | Explicit written permission | Separate agreement required |

## Signed Commercial Entitlement Tokens

- Independent Ed25519 key pair (`entitlementKeys[]` in `trusted-keys.json`), completely separate from release-signing keys.
- Schema: [../schemas/entitlement-token.schema.json](../schemas/entitlement-token.schema.json).
- Signs exact UTF-8 JSON bytes (`payloadBase64Url`) with Ed25519 (`base64url` unpadded signature).
- Validated claims: `tokenVersion`, `iss`, `aud`, `licenseId`, `customerId`, `licenseIdentifier` (`LicenseRef-ZIPP-Runtime-Proprietary`), `usageClass`, `allowedRuntimes`, optional `allowedModules`, optional normalized `allowedDomains` (exact host or single-level `*.example.com`), `nbf`, `iat`, `exp`, and bounded `offlineGraceSeconds` (max 30 days, only honored when `offline: true`).
- **Important security boundary:** Client-side WASM entitlement checks are policy hygiene, not unbreakable DRM. Authoritative commercial enforcement for FormLogic occurs in authenticated server-side publish/deploy flows. Entitlements **never** grant extra sandbox capabilities.
- Standard Apache-2.0 SoftN web and `legacy-ui` containers are **never** gated by proprietary entitlements.
