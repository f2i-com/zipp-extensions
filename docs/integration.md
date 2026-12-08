# SoftN, FormLogic & OAIY Integration Guide

## Architecture

ZIPP Runtime Extensions run as **sibling runtimes** managed by the SoftN host (`@softn/container`), **not** as `ZippEngineTier` variants and **not** inside ZIPP's JavaScript VM.

- Normal SoftN `web` and `legacy-ui` containers trigger **zero** extension network requests.
- Extensions are staged at build/install time into a verified **same-origin** directory: `dist/runtime/extensions/<runtimeId>/<version>/` plus `dist/runtime/extensions/catalogue.json`.
- SoftN's consumer lock file (`extensions.lock.json`) pins exact versions, tags, and SHA-256 digests (`archiveSha256`, `manifestSha256`, `sumsSha256`).
- Guest `.softn` manifests declare an `applicationRuntime` block with an allowlisted `id`, `adapterApiVersion: 1`, and a normalized relative `entry` path inside the archive. Guest archives may **never** specify arbitrary remote adapter URLs.

## Bundle Manifest Example

```json
{
  "engine": 2,
  "name": "Inventory Management",
  "version": "1.0.0",
  "main": "app/Inventory.exe",
  "applicationRuntime": {
    "id": "zipp-dotnet",
    "adapterApiVersion": 1,
    "entry": "app/Inventory.exe",
    "format": "pe-managed"
  }
}
```

## Adapter API v1 Lifecycle

```
resolve verified pack
  -> verify entitlement & licensing notice
  -> compute effective capabilities (request ∩ runtime ∩ hostPolicy ∩ consent)
  -> create scoped RuntimeContext (no window/eval/host DB/shell)
  -> adapter.mount(ctx)
  -> adapter.audit(pkg)   (reject unsupported/blocked)
  -> adapter.load(pkg)
  -> adapter.start()
  -> dispatch() / subscribe()
  -> adapter.stop()
  -> adapter.exportState?() (flush permitted state)
  -> adapter.dispose()    (idempotent; terminates Workers & frees listeners)
```

## HTTP Serving Requirements

- Serve `.wasm` with `Content-Type: application/wasm`.
- Serve precompressed `.wasm.br` only when `Accept-Encoding` includes `br`, with `Content-Type: application/wasm`, `Content-Encoding: br`, and `Vary: Accept-Encoding`.
- Keep COOP/COEP/CORP isolation headers consistent with SoftN (`Cross-Origin-Opener-Policy: same-origin`, `Cross-Origin-Embedder-Policy: credentialless`, `Cross-Origin-Resource-Policy: same-origin`).
- Cache immutable versioned directories (`/runtime/extensions/<id>/<version>/...`) aggressively; revalidate `catalogue.json` / `registry.json`.
