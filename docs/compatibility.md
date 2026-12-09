# Compatibility & Supported Subsets

No runtime extension claims arbitrary compatibility with every Windows EXE, Flash SWF, Android APK, or iOS IPA. Always run `adapter.audit(pkg)` before launching and display unsupported APIs or native library findings to the user.

## `zipp-dotnet` (`.NET` / WinForms + optional lazy Classic `VB6`)

- **Supported input kinds:** `pe-managed` (`.exe`, `.dll`, `.zip` app packages), `vb6` (lazy-loaded `pkg-vb6/` submodule), optional `zbc` sidecar (`pkg-zbc/`).
- **Default pack excludes:** Optional Roslyn compiler (`pkg-compiler/`).
- **Known limits:** Targets managed `.NET` WinForms / console subset (`net48-winforms-v1` profile) plus Classic VB6 business runtime subset. Native x86/x64 P/Invoke DLLs, COM ActiveX outside built-in shims, OS registry writes, and unrestricted filesystem/network access are unsupported or denied by default.

## `zipp-flash` (Player Runtime)

- **Supported input kinds:** `swf` (FWS/CWS/ZWS, AVM1 & AVM2 subset), `zbc` (compiled ZIPP bytecode container).
- **Default pack excludes:** VZFD authoring IDE (`ide/`) and optional decompiler WASM (`pkg-decompiler/`).
- **Known limits:** Isolated Canvas 2D + Web Audio playback. Arbitrary socket/XMLSocket, native AIR extensions, Adobe DRM, and unrestricted `navigateToURL` are blocked by default. SharedObjects stay scoped per container namespace.

## `zipp-android` (APK / DEX / JAR)

- **Supported input kinds:** `apk`, `dex`, `jar`.
- **Execution model:** Dedicated Web Worker (`worker.js`) compiling DEX/JVM bytecode onto pinned `zipp-vm` (`v0.0.48`) with Canvas host renderer and bounded state snapshots.
- **Known limits:** Native JNI `.so` libraries (ARM/x86), Google Play Services, background system services, Android hardware drivers, and WebView engines are unsupported. Android manifest permissions do **not** automatically grant browser capabilities.

## `zipp-ios` (**Experimental Research Runtime**)

- **Supported input kinds:** `ipa`, `macho-arm64` — **authorised, unencrypted ARM64 binaries only**, targeting the independently authored Foundation/UIKit subset.
- **Status:** `experimental: true` — requires explicit host flag (`allowExperimental: true`) and manifest acknowledgement.
- **Explicitly unsupported:** Encrypted App Store IPAs (no FairPlay/DRM decryption), Apple system libraries/SDK frameworks, Metal/ARKit, arbitrary third-party native frameworks.

## `zipp-bi` (Analytics & Power BI PBIP / Native FormLogic Runtime)

- **Supported input kinds:** `pbip-zip` (source-backed PBIP + enhanced PBIR + TMDL/TMSL project archives with explicit CSV/JSON/XDB datasets), `bi-native` (identical semantic model & visual IR authored natively for FormLogic), plus inspect-only `pbix` / `pbit` containers.
- **Execution model:** Dedicated Web Worker (`worker.js`) evaluating an independent Rust/WASM semantic engine (DAX D1–D3 subset, Power Query M PQ1 + selected PQ2 subset, atomic refresh) paired with a zero-dependency XSS-safe host SVG/DOM renderer (`renderer.js`).
- **Explicitly unsupported:** Arbitrary PBIX/PBIT/ABF binary cache decoding, VertiPaq binary compatibility, DirectQuery, composite models, live connections, custom `.pbiviz` visuals, gateway integration, cross-highlighting, and unapproved imported RLS/OLS in hosted mode (unsupported required features block launch fail-closed).

## `zipp-office` (VBA, Access & Excel Compatibility Runtime)

- **Supported input kinds:** Base VBA (`vba-source`, `vba-project`, `vba-project-bin` MS-OVBA source extraction), lazy `access` submodule (`access-bundle` Mode A JSON/ZIP apps on XDB v0.1.4 SQLite + Mode B direct `.mdb`/`.accdb` Jet/ACE binary table import), and lazy `excel` submodule (`.xlsx`, `.xlsm`, `.xlsb` BIFF12, `.xls` BIFF8 workbooks, formula evaluator, and SHA-256 trust-gated macro execution).
- **Execution model:** Dedicated Web Worker (`worker.js`) lazily instantiating `pkg-vba/`, `pkg-access/`, and `pkg-excel/` WebAssembly modules with zero `unsafe` Rust code, step/memory budgets, and a zero-`innerHTML` SoftN host adapter (`adapters/softn-adapter.js`).
- **Explicitly unsupported:** Faithful Microsoft Office binary round-tripping, encrypted or password-locked workbooks/projects/databases, native DLL `Declare` execution, `Shell`, `CreateObject`, `GetObject`, ActiveX/OLE embedding, Power Query, XLM macro sheets, and unrestricted host filesystem/network access (blocked by default-deny capabilities).
