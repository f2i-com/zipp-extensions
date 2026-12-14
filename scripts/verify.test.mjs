/**
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 f2i.com
 *
 * Self-contained unit & security vector tests for zipp-extensions.
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import zlib from 'node:zlib';
import {
  generateKeyPair,
  sha256Hex,
  signEntitlementClaims,
  signRawBytes,
  verifyRawBytes,
} from './sign-artifact.mjs';
import { PROPRIETARY_LICENSE, verifyPackBuffer } from './verify-pack.mjs';
import { verifyRegistryBytes } from './verify-registry.mjs';
import { catalogueLicense } from './update-registry.mjs';
import {
  createLicenseAcceptanceRecord,
  evaluateRuntimeEntitlement,
  formatLicensingNotice,
  hostnameMatchesRule,
  isLicenseAcceptanceValid,
  normalizeHostname,
  verifyDetachedSignature,
  verifyEntitlementToken,
} from '../sdk/runtime-loader.js';

test('catalogue header follows the licence text independently of old releases', () => {
  const bytes = Buffer.from('Sample terms\r\nVersion: 2.4\r\n');
  const reg = { licenseVersion: '1.0', runtimes: { historical: { licenseVersion: '1.0' } } };
  const next = { ...reg, ...catalogueLicense(bytes) };
  assert.equal(next.licenseVersion, '2.4');
  assert.equal(next.licenseSha256, sha256Hex(bytes));
  assert.equal(next.runtimes.historical.licenseVersion, '1.0');
  assert.throws(() => catalogueLicense(Buffer.from('Version: ..')), /Missing version/);
  assert.match(catalogueLicense().licenseVersion, /^\d+\.\d+/);
});

function makeZip(entries) {
  const localParts = [];
  const cdParts = [];
  let offset = 0;
  for (const { name, data, method = 8 } of entries) {
    const nameBuf = Buffer.from(name, 'utf8');
    const raw = Buffer.isBuffer(data) ? data : Buffer.from(data, 'utf8');
    const crc = zlib.crc32(raw) >>> 0;
    const comp = method === 8 ? zlib.deflateRawSync(raw) : raw;

    const lh = Buffer.alloc(30);
    lh.writeUInt32LE(0x04034b50, 0);
    lh.writeUInt16LE(20, 4);
    lh.writeUInt16LE(0x0800, 6);
    lh.writeUInt16LE(method, 8);
    lh.writeUInt32LE(crc, 14);
    lh.writeUInt32LE(comp.length, 18);
    lh.writeUInt32LE(raw.length, 22);
    lh.writeUInt16LE(nameBuf.length, 26);
    localParts.push(lh, nameBuf, comp);

    const ch = Buffer.alloc(46);
    ch.writeUInt32LE(0x02014b50, 0);
    ch.writeUInt16LE(0x0314, 4);
    ch.writeUInt16LE(20, 6);
    ch.writeUInt16LE(0x0800, 8);
    ch.writeUInt16LE(method, 10);
    ch.writeUInt32LE(crc, 16);
    ch.writeUInt32LE(comp.length, 20);
    ch.writeUInt32LE(raw.length, 24);
    ch.writeUInt16LE(nameBuf.length, 28);
    ch.writeUInt32LE((0o100644 << 16) >>> 0, 38);
    ch.writeUInt32LE(offset, 42);
    cdParts.push(ch, nameBuf);

    offset += lh.length + nameBuf.length + comp.length;
  }
  const cdBuf = Buffer.concat(cdParts);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(cdBuf.length, 12);
  eocd.writeUInt32LE(offset, 16);
  return Buffer.concat([...localParts, cdBuf, eocd]);
}

function buildValidPack(overrides = {}, extraEntries = []) {
  const adapter = Buffer.from('export function createRuntimeAdapter() { return { id: "zipp-dotnet", apiVersion: 1 }; }\n');
  const lic = Buffer.from(`ZIPP Runtime Extensions (${PROPRIETARY_LICENSE})\n`);
  const notices = Buffer.from('Third-party notices\n');
  const manifest = {
    manifestSchemaVersion: 1,
    runtimeId: 'zipp-dotnet',
    displayName: 'ZIPP-.NET',
    runtimeVersion: '0.1.0',
    adapterApiVersion: 1,
    rendererProtocolVersion: 2,
    sourceCommit: '0123456789abcdef0123456789abcdef01234567',
    generatedAt: '2026-12-09T00:00:00Z',
    internalEngines: { dotnetProfile: 'net48-winforms-v1' },
    supportedInputKinds: ['pe-managed', 'vb6'],
    requiredHostApis: ['Worker', 'WebAssembly'],
    license: PROPRIETARY_LICENSE,
    licenseVersion: '1.0',
    licenseSha256: sha256Hex(lic),
    licensing: {
      nonCommercialDevelopment: true,
      commercialEvaluationPermitted: true,
      commercialEvaluationDays: 30,
      publicHostingRequiresLicense: true,
      permittedDevelopmentHosts: ['softn', 'oaiy'],
      commercialLicenseRequired: true,
      commercialLicensingUrl: 'https://formlogic.com',
      licenseUrl: 'https://github.com/f2i-com/zipp-extensions/blob/main/LICENSE-RUNTIMES.txt',
      redistributionRequiresPermission: true,
      sourceAvailable: false,
      userCodeUnencumbered: true,
    },
    noticeFiles: { license: 'LICENSE.txt', thirdPartyNotices: 'THIRD-PARTY-NOTICES.txt' },
    experimental: false,
    capabilities: { supported: ['storage'], defaultGranted: [] },
    resourceDefaults: { maxStepsPerDispatch: 5_000_000, dispatchTimeoutMs: 15_000 },
    entry: 'adapters/softn-adapter.js',
    files: [
      { path: 'adapters/softn-adapter.js', bytes: adapter.length, sha256: sha256Hex(adapter), role: 'adapter' },
      { path: 'LICENSE.txt', bytes: lic.length, sha256: sha256Hex(lic), role: 'license' },
      { path: 'THIRD-PARTY-NOTICES.txt', bytes: notices.length, sha256: sha256Hex(notices), role: 'notices' },
    ],
    ...overrides,
  };
  const manifestBytes = Buffer.from(`${JSON.stringify(manifest, null, 2)}\n`, 'utf8');
  const zip = makeZip([
    { name: 'runtime-manifest.json', data: manifestBytes },
    { name: 'adapters/softn-adapter.js', data: adapter },
    { name: 'LICENSE.txt', data: lic },
    { name: 'THIRD-PARTY-NOTICES.txt', data: notices },
    ...extraEntries,
  ]);
  return { zip, manifestBytes, manifest };
}

test('Ed25519 detached signature verifies exact bytes in Node CLI and Web Crypto SDK', async () => {
  const { publicRecord, privateKeyPem } = generateKeyPair('k-2026-test');
  const payload = Buffer.from('{"hello":"world","seq":1}\n', 'utf8');
  const sig = signRawBytes(payload, privateKeyPem, 'k-2026-test');

  assert.equal(verifyRawBytes(payload, sig, [publicRecord]).valid, true);
  assert.equal((await verifyDetachedSignature(new Uint8Array(payload), sig, [publicRecord])).valid, true);

  // One whitespace change must break verification (exact UTF-8 bytes)
  const altered = Buffer.from('{"hello": "world","seq":1}\n', 'utf8');
  assert.equal(verifyRawBytes(altered, sig, [publicRecord]).valid, false);
  assert.equal((await verifyDetachedSignature(new Uint8Array(altered), sig, [publicRecord])).valid, false);

  // Revoked key is rejected
  assert.equal(verifyRawBytes(payload, sig, [publicRecord], ['k-2026-test']).valid, false);
  assert.equal((await verifyDetachedSignature(new Uint8Array(payload), sig, [publicRecord], ['k-2026-test'])).valid, false);

  // Wrong key is rejected
  const other = generateKeyPair('k-2026-test');
  assert.equal(verifyRawBytes(payload, sig, [other.publicRecord]).valid, false);
});

test('verifyPackBuffer passes a valid signed pack and catches tampering/forbidden files', () => {
  const { publicRecord, privateKeyPem } = generateKeyPair('rel-1');
  const { zip, manifestBytes } = buildValidPack();
  const sig = signRawBytes(manifestBytes, privateKeyPem, 'rel-1');

  const ok = verifyPackBuffer(zip, {
    signatureEnvelope: sig,
    trustedKeys: [publicRecord],
    requireSignature: true,
    expectedRuntime: 'zipp-dotnet',
    expectedVersion: '0.1.0',
  });
  assert.equal(ok.ok, true, ok.errors.join('; '));

  // Missing signature when required
  const noSig = verifyPackBuffer(zip, { requireSignature: true });
  assert.equal(noSig.ok, false);

  // Unexpected unlisted file
  const withExtra = buildValidPack({}, [{ name: 'sneaky.js', data: 'console.log(1);' }]);
  assert.equal(verifyPackBuffer(withExtra.zip).ok, false);

  // Forbidden Rust source file
  const withRs = buildValidPack({}, [{ name: 'src/lib.rs', data: 'fn main() {}' }]);
  const rsRes = verifyPackBuffer(withRs.zip);
  assert.equal(rsRes.ok, false);
  assert.ok(rsRes.errors.some((e) => /Forbidden file/.test(e)));

  // Path traversal rejected
  const traversalZip = makeZip([{ name: '../escape.js', data: 'bad' }]);
  assert.equal(verifyPackBuffer(traversalZip).ok, false);

  // Case-insensitive collision rejected
  const collideZip = makeZip([
    { name: 'Worker.js', data: 'a' },
    { name: 'worker.js', data: 'b' },
  ]);
  const colRes = verifyPackBuffer(collideZip);
  assert.equal(colRes.ok, false);
  assert.ok(colRes.errors.some((e) => /collision/i.test(e)));

  // Non-experimental zipp-ios rejected
  const badIos = buildValidPack({ runtimeId: 'zipp-ios', experimental: false });
  assert.equal(verifyPackBuffer(badIos.zip).ok, false);

  // Secret leakage caught
  const withSecret = buildValidPack({}, [{ name: 'notes.txt', data: '-----BEGIN PRIVATE KEY-----\nabc' }]);
  const secRes = verifyPackBuffer(withSecret.zip);
  assert.equal(secRes.ok, false);
  assert.ok(secRes.errors.some((e) => /Potential secret/.test(e)));

  // License digest tampering is rejected fail-closed
  const badLicSha = buildValidPack({ licenseSha256: 'f'.repeat(64) });
  const licRes = verifyPackBuffer(badLicSha.zip, { requireLicenseDigest: true });
  assert.equal(licRes.ok, false);
  assert.ok(licRes.errors.some((e) => /licenseSha256 mismatch/.test(e)));

  // Legacy immutable 0.0.1 packs without licenseVersion/licenseSha256 remain readable unless requireLicenseDigest=true
  const legacyPack = buildValidPack({ licenseVersion: undefined, licenseSha256: undefined });
  assert.equal(verifyPackBuffer(legacyPack.zip).ok, true);
  assert.equal(verifyPackBuffer(legacyPack.zip, { requireLicenseDigest: true }).ok, false);
});

test('licence acceptance records bind runtimeId, licenseVersion, and exact LICENSE.txt SHA-256', () => {
  const shaV1 = 'a'.repeat(64);
  const shaV2 = 'b'.repeat(64);
  const rec = createLicenseAcceptanceRecord({
    runtimeId: 'zipp-dotnet',
    runtimeVersion: '0.0.2',
    hostKind: 'softn',
    licenseVersion: '1.0',
    licenseSha256: shaV1,
    usageMode: 'personal-noncommercial',
  });
  assert.equal(isLicenseAcceptanceValid(rec, { runtimeId: 'zipp-dotnet', licenseVersion: '1.0', licenseSha256: shaV1 }), true);
  assert.equal(isLicenseAcceptanceValid(rec, { runtimeId: 'zipp-flash', licenseVersion: '1.0', licenseSha256: shaV1 }), false);
  assert.equal(isLicenseAcceptanceValid(rec, { runtimeId: 'zipp-dotnet', licenseVersion: '1.1', licenseSha256: shaV1 }), false);
  assert.equal(isLicenseAcceptanceValid(rec, { runtimeId: 'zipp-dotnet', licenseVersion: '1.0', licenseSha256: shaV2 }), false);
  assert.throws(() => createLicenseAcceptanceRecord({ runtimeId: 'zipp-dotnet', licenseSha256: 'not-hex' }));
});

test('verifyRegistryBytes enforces monotonic sequence and proprietary licence', () => {
  const { publicRecord, privateKeyPem } = generateKeyPair('rel-1');
  const regBytes = Buffer.from(JSON.stringify({
    schemaVersion: 1,
    sequence: 5,
    updatedAt: '2026-12-09T00:00:00Z',
    repository: 'https://github.com/f2i-com/zipp-extensions',
    license: PROPRIETARY_LICENSE,
    licenseVersion: '1.0',
    licenseSha256: 'a'.repeat(64),
    licensing: {
      nonCommercialDevelopment: true,
      commercialEvaluationPermitted: true,
      commercialEvaluationDays: 30,
      publicHostingRequiresLicense: true,
      permittedDevelopmentHosts: ['softn', 'oaiy'],
      commercialLicenseRequired: true,
      commercialLicensingUrl: 'https://formlogic.com',
      licenseUrl: 'https://github.com/f2i-com/zipp-extensions/blob/main/LICENSE-RUNTIMES.txt',
      redistributionRequiresPermission: true,
      sourceAvailable: false,
      userCodeUnencumbered: true,
    },
    runtimes: {},
  }));
  const sig = signRawBytes(regBytes, privateKeyPem, 'rel-1');

  assert.equal(verifyRegistryBytes(regBytes, { signatureEnvelope: sig, trustedKeys: [publicRecord], minSequence: 5, requireSignature: true }).ok, true);
  assert.equal(verifyRegistryBytes(regBytes, { minSequence: 6 }).ok, false);
});

test('entitlement verification enforces free non-commercial, evaluation, domain, audience, expiry & offline grace', async () => {
  assert.equal(normalizeHostname('https://App.Example.COM:8443/path'), 'app.example.com');
  assert.equal(hostnameMatchesRule('app.example.com', 'app.example.com'), true);
  assert.equal(hostnameMatchesRule('sub.example.com', '*.example.com'), true);
  assert.equal(hostnameMatchesRule('a.b.example.com', '*.example.com'), false);
  assert.equal(hostnameMatchesRule('evil.com', '*'), false);
  assert.equal(hostnameMatchesRule('foo.com', '*.com'), false);

  // Free personal use in SoftN and OAIY
  const freeSoftn = await evaluateRuntimeEntitlement({
    runtimeId: 'zipp-dotnet',
    hostKind: 'softn',
    usageMode: 'personal-noncommercial',
  });
  assert.equal(freeSoftn.allowed, true);
  assert.equal(freeSoftn.mode, 'free-noncommercial');

  const freeOaiy = await evaluateRuntimeEntitlement({
    runtimeId: 'zipp-flash',
    hostKind: 'oaiy',
    usageMode: 'educational',
  });
  assert.equal(freeOaiy.allowed, true);
  assert.equal(freeOaiy.mode, 'free-noncommercial');

  // Commercial evaluation in SoftN
  const evalSoftn = await evaluateRuntimeEntitlement({
    runtimeId: 'zipp-android',
    hostKind: 'softn',
    usageMode: 'commercial-evaluation',
  });
  assert.equal(evalSoftn.allowed, true);
  assert.equal(evalSoftn.mode, 'commercial-evaluation');

  // Commercial production without token is denied
  const deniedProd = await evaluateRuntimeEntitlement({
    runtimeId: 'zipp-dotnet',
    hostKind: 'formlogic',
    usageMode: 'commercial-production',
    hostname: 'app.acme.com',
  });
  assert.equal(deniedProd.allowed, false);
  assert.equal(deniedProd.mode, 'denied');

  // Valid signed token
  const { publicRecord, privateKeyPem } = generateKeyPair('ent-1', 'commercial-entitlement');
  const now = 1_800_000_000;
  const token = signEntitlementClaims(
    {
      tokenVersion: 1,
      iss: 'https://formlogic.com',
      aud: 'self-hosted',
      licenseId: 'LIC-2026-0001',
      customerId: 'CUST-ACME',
      licenseIdentifier: PROPRIETARY_LICENSE,
      usageClass: 'commercial-self-hosted',
      allowedRuntimes: ['zipp-dotnet'],
      allowedModules: ['vb6'],
      allowedDomains: ['app.acme.com', '*.staging.acme.com'],
      iat: now - 60,
      exp: now + 3600,
      offlineGraceSeconds: 86400,
    },
    privateKeyPem,
    'ent-1'
  );

  const okProd = await evaluateRuntimeEntitlement({
    runtimeId: 'zipp-dotnet',
    hostKind: 'self-hosted',
    usageMode: 'commercial-production',
    hostname: 'app.acme.com',
    optionalModules: ['vb6'],
    token,
    trustedKeys: [publicRecord],
    nowUnixSeconds: now,
  });
  assert.equal(okProd.allowed, true);
  assert.equal(okProd.mode, 'commercial-entitled');

  // Wrong domain fails
  const wrongDomain = await verifyEntitlementToken(token, [publicRecord], {
    runtimeId: 'zipp-dotnet',
    audience: 'self-hosted',
    hostname: 'evil.example.org',
    nowUnixSeconds: now,
  });
  assert.equal(wrongDomain.valid, false);

  // Wrong audience fails
  const wrongAud = await verifyEntitlementToken(token, [publicRecord], {
    runtimeId: 'zipp-dotnet',
    audience: 'oem',
    hostname: 'app.acme.com',
    nowUnixSeconds: now,
  });
  assert.equal(wrongAud.valid, false);

  // Wrong runtime fails
  const wrongRt = await verifyEntitlementToken(token, [publicRecord], {
    runtimeId: 'zipp-flash',
    audience: 'self-hosted',
    hostname: 'app.acme.com',
    nowUnixSeconds: now,
  });
  assert.equal(wrongRt.valid, false);

  // Expired online fails, expired within offline grace succeeds offline
  const expOnline = await verifyEntitlementToken(token, [publicRecord], {
    runtimeId: 'zipp-dotnet',
    audience: 'self-hosted',
    hostname: 'app.acme.com',
    nowUnixSeconds: now + 7200,
    offline: false,
  });
  assert.equal(expOnline.valid, false);

  const expOfflineGrace = await verifyEntitlementToken(token, [publicRecord], {
    runtimeId: 'zipp-dotnet',
    audience: 'self-hosted',
    hostname: 'app.acme.com',
    nowUnixSeconds: now + 7200,
    offline: true,
  });
  assert.equal(expOfflineGrace.valid, true);
  assert.equal(expOfflineGrace.inOfflineGrace, true);

  // Licensing notice includes key statements
  const notice = formatLicensingNotice('zipp-ios', undefined, true);
  assert.match(notice, /LicenseRef-ZIPP-Runtime-Proprietary/);
  assert.match(notice, /EXPERIMENTAL/);
  assert.match(notice, /Apache-2\.0/);

  // IPv6 host normalization & NaN timestamp / usageClass hardening
  assert.equal(normalizeHostname('https://[::1]:8443/app'), '::1');
  assert.equal(normalizeHostname('[::1]:8443'), '::1');
  assert.equal(normalizeHostname('2001:db8::1'), '2001:db8::1');
  const nanNow = await verifyEntitlementToken(token, [publicRecord], {
    runtimeId: 'zipp-dotnet',
    audience: 'self-hosted',
    hostname: 'app.acme.com',
    nowUnixSeconds: Number.NaN,
  });
  assert.equal(nanNow.valid, false);
  const devToken = signEntitlementClaims(
    {
      tokenVersion: 1,
      iss: 'https://formlogic.com',
      aud: 'self-hosted',
      licenseId: 'LIC-2026-DEV',
      customerId: 'CUST-ACME',
      licenseIdentifier: PROPRIETARY_LICENSE,
      usageClass: 'commercial-dev',
      allowedRuntimes: ['zipp-dotnet'],
      iat: now - 60,
      exp: now + 3600,
    },
    privateKeyPem,
    'ent-1'
  );
  const devOnProd = await evaluateRuntimeEntitlement({
    runtimeId: 'zipp-dotnet',
    hostKind: 'self-hosted',
    usageMode: 'commercial-production',
    token: devToken,
    trustedKeys: [publicRecord],
    nowUnixSeconds: now,
  });
  assert.equal(devOnProd.allowed, false);
  const missingModules = await verifyEntitlementToken(devToken, [publicRecord], {
    runtimeId: 'zipp-dotnet',
    audience: 'self-hosted',
    optionalModules: ['vb6'],
    nowUnixSeconds: now,
  });
  assert.equal(missingModules.valid, false);
});

test('zipp-bi runtime pack, registry record (bi-v*), .abf rejection, and entitlements verify cleanly', async () => {
  const { publicRecord, privateKeyPem } = generateKeyPair('rel-bi-1');
  const { zip, manifestBytes } = buildValidPack({
    runtimeId: 'zipp-bi',
    displayName: 'ZIPP-BI Analytics Runtime',
    runtimeVersion: '0.1.0',
    supportedInputKinds: ['pbip-zip', 'bi-native', 'pbix', 'pbit'],
    internalEngines: { dax: '0.1.0', powerQueryM: '0.1.0' },
  });
  const sig = signRawBytes(manifestBytes, privateKeyPem, 'rel-bi-1');

  const ok = verifyPackBuffer(zip, {
    signatureEnvelope: sig,
    trustedKeys: [publicRecord],
    requireSignature: true,
    requireLicenseDigest: true,
    expectedRuntime: 'zipp-bi',
    expectedVersion: '0.1.0',
  });
  assert.equal(ok.ok, true, ok.errors.join('; '));

  // Forbidden Power BI cache/binary files (.abf) must never enter public packs
  const withAbf = buildValidPack(
    { runtimeId: 'zipp-bi', displayName: 'ZIPP-BI Analytics Runtime' },
    [{ name: 'cache.abf', data: 'fake-abf' }]
  );
  const abfRes = verifyPackBuffer(withAbf.zip);
  assert.equal(abfRes.ok, false);
  assert.ok(abfRes.errors.some((e) => /Forbidden file/.test(e)));

  // Registry record with bi-v0.1.0 tag validates cleanly
  const regBytes = Buffer.from(JSON.stringify({
    schemaVersion: 1,
    sequence: 12,
    updatedAt: '2026-12-09T00:00:00Z',
    repository: 'https://github.com/f2i-com/zipp-extensions',
    license: PROPRIETARY_LICENSE,
    licenseVersion: '1.0',
    licenseSha256: 'a'.repeat(64),
    licensing: {
      nonCommercialDevelopment: true,
      commercialEvaluationPermitted: true,
      commercialEvaluationDays: 30,
      publicHostingRequiresLicense: true,
      permittedDevelopmentHosts: ['softn', 'oaiy'],
      commercialLicenseRequired: true,
      commercialLicensingUrl: 'https://formlogic.com',
      licenseUrl: 'https://github.com/f2i-com/zipp-extensions/blob/main/LICENSE-RUNTIMES.txt',
      redistributionRequiresPermission: true,
      sourceAvailable: false,
      userCodeUnencumbered: true,
    },
    runtimes: {
      'zipp-bi': {
        version: '0.1.0',
        adapterApiVersion: 1,
        tag: 'bi-v0.1.0',
        archiveFile: 'zipp-bi-0.1.0.zip',
        archiveBytes: zip.length,
        archiveSha256: sha256Hex(zip),
        manifestSha256: sha256Hex(manifestBytes),
        sumsSha256: 'b'.repeat(64),
        publishedAt: '2026-12-09T00:00:00Z',
        formats: ['pbip-zip', 'bi-native', 'pbix', 'pbit'],
        license: PROPRIETARY_LICENSE,
        licenseVersion: '1.0',
        licenseSha256: 'a'.repeat(64),
        licensing: {
          nonCommercialDevelopment: true,
          commercialEvaluationPermitted: true,
          commercialEvaluationDays: 30,
          publicHostingRequiresLicense: true,
          permittedDevelopmentHosts: ['softn', 'oaiy'],
          commercialLicenseRequired: true,
          commercialLicensingUrl: 'https://formlogic.com',
          licenseUrl: 'https://github.com/f2i-com/zipp-extensions/blob/main/LICENSE-RUNTIMES.txt',
          redistributionRequiresPermission: true,
          sourceAvailable: false,
          userCodeUnencumbered: true,
        },
        experimental: false,
      },
    },
  }));
  const regSig = signRawBytes(regBytes, privateKeyPem, 'rel-bi-1');
  const regRes = verifyRegistryBytes(regBytes, {
    signatureEnvelope: regSig,
    trustedKeys: [publicRecord],
    minSequence: 12,
    requireSignature: true,
  });
  assert.equal(regRes.ok, true, regRes.errors.join('; '));

  // Entitlement evaluation accepts zipp-bi
  const freeBi = await evaluateRuntimeEntitlement({
    runtimeId: 'zipp-bi',
    hostKind: 'softn',
    usageMode: 'personal-noncommercial',
  });
  assert.equal(freeBi.allowed, true);
  assert.equal(freeBi.mode, 'free-noncommercial');
});

test('zipp-office runtime pack, registry record (office-v*), Office fixture rejection, and entitlements verify cleanly', async () => {
  const { publicRecord, privateKeyPem } = generateKeyPair('rel-office-1');
  const { zip, manifestBytes } = buildValidPack({
    runtimeId: 'zipp-office',
    displayName: 'ZIPP-Office (VBA, Access & Excel)',
    runtimeVersion: '0.0.1',
    supportedInputKinds: ['vba-source', 'vba-project', 'vba-project-bin', 'access-bundle', 'mdb', 'accdb', 'xlsx', 'xlsm', 'xlsb', 'xls'],
    internalEngines: { 'xdb-sqlite': '0.1.4', 'wasm-bindgen': '0.2.126' },
  });
  const sig = signRawBytes(manifestBytes, privateKeyPem, 'rel-office-1');

  const ok = verifyPackBuffer(zip, {
    signatureEnvelope: sig,
    trustedKeys: [publicRecord],
    requireSignature: true,
    requireLicenseDigest: true,
    expectedRuntime: 'zipp-office',
    expectedVersion: '0.0.1',
  });
  assert.equal(ok.ok, true, ok.errors.join('; '));

  // Forbidden Office binary fixtures (.mdb/.xlsm) must never enter public packs
  const withMdb = buildValidPack(
    { runtimeId: 'zipp-office', displayName: 'ZIPP-Office (VBA, Access & Excel)' },
    [{ name: 'sample.mdb', data: 'fake-mdb' }]
  );
  const mdbRes = verifyPackBuffer(withMdb.zip);
  assert.equal(mdbRes.ok, false);
  assert.ok(mdbRes.errors.some((e) => /Forbidden file/.test(e)));

  const withXlsm = buildValidPack(
    { runtimeId: 'zipp-office', displayName: 'ZIPP-Office (VBA, Access & Excel)' },
    [{ name: 'invoice.xlsm', data: 'fake-xlsm' }]
  );
  const xlsmRes = verifyPackBuffer(withXlsm.zip);
  assert.equal(xlsmRes.ok, false);
  assert.ok(xlsmRes.errors.some((e) => /Forbidden file/.test(e)));

  // Registry record with office-v0.0.1 tag validates cleanly
  const regBytes = Buffer.from(JSON.stringify({
    schemaVersion: 1,
    sequence: 13,
    updatedAt: '2026-12-09T00:00:00Z',
    repository: 'https://github.com/f2i-com/zipp-extensions',
    license: PROPRIETARY_LICENSE,
    licenseVersion: '1.0',
    licenseSha256: 'a'.repeat(64),
    licensing: {
      nonCommercialDevelopment: true,
      commercialEvaluationPermitted: true,
      commercialEvaluationDays: 30,
      publicHostingRequiresLicense: true,
      permittedDevelopmentHosts: ['softn', 'oaiy'],
      commercialLicenseRequired: true,
      commercialLicensingUrl: 'https://formlogic.com',
      licenseUrl: 'https://github.com/f2i-com/zipp-extensions/blob/main/LICENSE-RUNTIMES.txt',
      redistributionRequiresPermission: true,
      sourceAvailable: false,
      userCodeUnencumbered: true,
    },
    runtimes: {
      'zipp-office': {
        version: '0.0.1',
        adapterApiVersion: 1,
        tag: 'office-v0.0.1',
        archiveFile: 'zipp-office-0.0.1.zip',
        archiveBytes: zip.length,
        archiveSha256: sha256Hex(zip),
        manifestSha256: sha256Hex(manifestBytes),
        sumsSha256: 'b'.repeat(64),
        publishedAt: '2026-12-09T00:00:00Z',
        formats: ['vba-source', 'vba-project', 'vba-project-bin', 'access-bundle', 'mdb', 'accdb', 'xlsx', 'xlsm', 'xlsb', 'xls'],
        optionalModules: ['access', 'excel'],
        license: PROPRIETARY_LICENSE,
        licenseVersion: '1.0',
        licenseSha256: 'a'.repeat(64),
        licensing: {
          nonCommercialDevelopment: true,
          commercialEvaluationPermitted: true,
          commercialEvaluationDays: 30,
          publicHostingRequiresLicense: true,
          permittedDevelopmentHosts: ['softn', 'oaiy'],
          commercialLicenseRequired: true,
          commercialLicensingUrl: 'https://formlogic.com',
          licenseUrl: 'https://github.com/f2i-com/zipp-extensions/blob/main/LICENSE-RUNTIMES.txt',
          redistributionRequiresPermission: true,
          sourceAvailable: false,
          userCodeUnencumbered: true,
        },
        experimental: false,
      },
    },
  }));
  const regSig = signRawBytes(regBytes, privateKeyPem, 'rel-office-1');
  const regRes = verifyRegistryBytes(regBytes, {
    signatureEnvelope: regSig,
    trustedKeys: [publicRecord],
    minSequence: 13,
    requireSignature: true,
  });
  assert.equal(regRes.ok, true, regRes.errors.join('; '));

  // Entitlement evaluation accepts zipp-office
  const freeOffice = await evaluateRuntimeEntitlement({
    runtimeId: 'zipp-office',
    hostKind: 'softn',
    usageMode: 'personal-noncommercial',
  });
  assert.equal(freeOffice.allowed, true);
  assert.equal(freeOffice.mode, 'free-noncommercial');
});
