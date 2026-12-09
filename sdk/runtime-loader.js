/**
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 f2i.com
 *
 * Public zero-dependency SDK for loading verified, same-origin ZIPP Runtime
 * Extension packs and evaluating LicenseRef-ZIPP-Runtime-Proprietary metadata
 * and Ed25519-signed commercial entitlement tokens.
 *
 * Works in modern browsers (Web Crypto Ed25519) and Node.js >= 24.
 *
 * NOTE: This loader SDK is Apache-2.0 licensed. Compiled WebAssembly runtime
 * binaries loaded from extension packs remain proprietary to f2i.com under
 * LicenseRef-ZIPP-Runtime-Proprietary (see LICENSE-RUNTIMES.txt).
 */

export const ALLOWLISTED_RUNTIME_IDS = Object.freeze([
  'zipp-dotnet',
  'zipp-flash',
  'zipp-android',
  'zipp-ios',
  'zipp-bi',
  'zipp-office',
]);

export const PROPRIETARY_LICENSE_ID = 'LicenseRef-ZIPP-Runtime-Proprietary';
export const PROPRIETARY_LICENSE_VERSION = '1.1';
export const DEFAULT_COMMERCIAL_EVALUATION_DAYS = 30;
export const DEFAULT_LICENSE_URL =
  'https://github.com/f2i-com/zipp-extensions/blob/main/LICENSE-RUNTIMES.txt';

export const DEFAULT_LICENSOR = 'Website Live Pty Ltd';

export const DEFAULT_LICENSING_METADATA = Object.freeze({
  licensor: DEFAULT_LICENSOR,
  nonCommercialDevelopment: true,
  commercialEvaluationPermitted: true,
  commercialEvaluationDays: DEFAULT_COMMERCIAL_EVALUATION_DAYS,
  publicHostingRequiresLicense: true,
  permittedDevelopmentHosts: Object.freeze(['softn', 'oaiy']),
  commercialLicenseRequired: true,
  commercialLicensingUrl: 'https://formlogic.com',
  licenseUrl: DEFAULT_LICENSE_URL,
  redistributionRequiresPermission: true,
  sourceAvailable: false,
  userCodeUnencumbered: true,
});

const ALLOWLIST_SET = new Set(ALLOWLISTED_RUNTIME_IDS);
const BASE64URL_NOPAD_RE = /^[A-Za-z0-9_-]+$/;
const HEX64_RE = /^[0-9a-f]{64}$/;
const SAFE_REL_MODULE_RE = /^(?!\/)(?!.*(?:^|\/)\.\.?(?:\/|$))(?!.*\\)(?!.*:)[A-Za-z0-9_./-]+\.m?js$/;

export function isAllowlistedRuntimeId(id) {
  return typeof id === 'string' && ALLOWLIST_SET.has(id);
}

function base64UrlToBytes(input) {
  if (typeof input !== 'string' || !input || !BASE64URL_NOPAD_RE.test(input)) {
    throw new Error('Expected unpadded base64url string');
  }
  const padded = input.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (input.length % 4)) % 4);
  if (typeof Buffer !== 'undefined') {
    return new Uint8Array(Buffer.from(padded, 'base64'));
  }
  const bin = atob(padded);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i += 1) out[i] = bin.charCodeAt(i);
  return out;
}

async function sha256Hex(bytes) {
  const view = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  const digest = await globalThis.crypto.subtle.digest('SHA-256', view);
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, '0')).join('');
}

async function verifyEd25519Raw(rawPublicKey32, signature64, messageBytes) {
  if (rawPublicKey32.byteLength !== 32 || signature64.byteLength !== 64) {
    return false;
  }
  const key = await globalThis.crypto.subtle.importKey(
    'raw',
    rawPublicKey32,
    { name: 'Ed25519' },
    false,
    ['verify']
  );
  return globalThis.crypto.subtle.verify({ name: 'Ed25519' }, key, signature64, messageBytes);
}

/**
 * Normalize a DNS hostname for exact domain entitlement checks.
 * Strips whitespace, optional port, brackets (IPv6), and trailing dot; lowercases.
 */
export function normalizeHostname(host) {
  if (typeof host !== 'string') return '';
  let value = host.trim().toLowerCase();
  if (!value) return '';
  if (value.includes('://')) {
    try {
      value = new URL(value).hostname.toLowerCase();
    } catch {
      return '';
    }
    if (value.startsWith('[') && value.endsWith(']')) {
      value = value.slice(1, -1);
    }
  } else {
    const slash = value.indexOf('/');
    if (slash >= 0) value = value.slice(0, slash);
    if (value.startsWith('[')) {
      const end = value.indexOf(']');
      if (end < 0) return '';
      value = value.slice(1, end);
    } else {
      const firstColon = value.indexOf(':');
      if (firstColon >= 0 && firstColon === value.lastIndexOf(':')) {
        value = value.slice(0, firstColon);
      }
    }
  }
  return value.replace(/\.+$/, '');
}

/**
 * Match a normalized hostname against an entitlement domain rule.
 * Supports exact hostnames (`app.example.com`) and single-label wildcards (`*.example.com`).
 * Rejects bare `*` or TLD wildcards (`*.com`).
 */
export function hostnameMatchesRule(hostname, rule) {
  const normHost = normalizeHostname(hostname);
  const normRule = normalizeHostname(rule);
  if (!normHost || !normRule || normRule === '*') return false;
  if (normRule.startsWith('*.')) {
    const base = normRule.slice(2);
    if (!base.includes('.')) return false;
    if (!normHost.endsWith(`.${base}`)) return false;
    const prefix = normHost.slice(0, normHost.length - base.length - 1);
    return prefix.length > 0 && !prefix.includes('.');
  }
  return normHost === normRule;
}

/**
 * Human-readable licensing notice surfaced by SoftN and OAIY when installing or
 * running a proprietary runtime extension.
 */
export function formatLicensingNotice(runtimeId, licensing = DEFAULT_LICENSING_METADATA, experimental = false) {
  const url = licensing?.commercialLicensingUrl || DEFAULT_LICENSING_METADATA.commercialLicensingUrl;
  const evalDays =
    Number.isInteger(licensing?.commercialEvaluationDays) && licensing.commercialEvaluationDays > 0
      ? licensing.commercialEvaluationDays
      : DEFAULT_COMMERCIAL_EVALUATION_DAYS;
  const hosts = Array.isArray(licensing?.permittedDevelopmentHosts) && licensing.permittedDevelopmentHosts.length > 0
    ? licensing.permittedDevelopmentHosts.map((h) => (h === 'softn' ? 'SoftN' : h === 'oaiy' ? 'OAIY' : h.toUpperCase())).join(' and ')
    : 'SoftN and OAIY';
  const parts = [
    `${runtimeId} is a proprietary compiled runtime extension (${PROPRIETARY_LICENSE_ID} v${PROPRIETARY_LICENSE_VERSION}, Copyright Website Live Pty Ltd, ABN 71 656 677 280, ACN 656 677 280). Source code is not published.`,
    `Free for personal, educational, and non-commercial development and testing in official ${hosts} distributions.`,
  ];
  if (licensing?.commercialEvaluationPermitted !== false) {
    parts.push(
      `Limited internal, non-production commercial evaluation is permitted for up to ${evalDays} days; a commercial licence is required before commencing any commercial use outside the permitted evaluation period.`
    );
  }
  parts.push(
    `Public or production hosting (commercial or non-commercial), commercial self-hosting, OEM embedding, or redistribution requires an appropriate licence (${url}).`,
    'Your applications, source code, and data remain yours and may be sold independently without runtime bundling. ZIPP Core and SoftN Core remain Apache-2.0.'
  );
  if (experimental) {
    parts.push('EXPERIMENTAL: Research runtime covering a documented subset only — not for arbitrary production binaries.');
  }
  return parts.join(' ');
}

/**
 * Create a structured licence acceptance record suitable for local persistence
 * in SoftN / OAIY and server-side audit logging for commercial accounts.
 */
export function createLicenseAcceptanceRecord(options) {
  if (!isAllowlistedRuntimeId(options?.runtimeId)) {
    throw new Error(`Cannot record licence acceptance for unknown runtime "${String(options?.runtimeId)}"`);
  }
  const sha =
    typeof options.licenseSha256 === 'string' && HEX64_RE.test(options.licenseSha256)
      ? options.licenseSha256
      : null;
  if (options.licenseSha256 !== undefined && options.licenseSha256 !== null && sha === null) {
    throw new Error('licenseSha256 must be a 64-character lowercase hex SHA-256 digest or null');
  }
  return {
    schemaVersion: 1,
    runtimeId: options.runtimeId,
    runtimeVersion: String(options.runtimeVersion ?? ''),
    hostKind: options.hostKind || 'softn',
    license: PROPRIETARY_LICENSE_ID,
    licenseVersion: String(options.licenseVersion || PROPRIETARY_LICENSE_VERSION),
    licenseSha256: sha,
    acceptedAt: options.acceptedAt || new Date().toISOString().replace(/\.\d{3}Z$/, 'Z'),
    usageMode: options.usageMode || 'personal-noncommercial',
    ...(options.commercialRequested ? { commercialRequested: true } : {}),
  };
}

/**
 * Verify whether a persisted acceptance record still matches the runtime pack's
 * required licence identifier, version, and SHA-256 digest.
 * Bumping `licenseVersion` or changing `LICENSE.txt` automatically returns `false`.
 */
export function isLicenseAcceptanceValid(record, expected) {
  if (!record || typeof record !== 'object' || Array.isArray(record)) return false;
  if (record.schemaVersion !== 1) return false;
  if (record.license !== PROPRIETARY_LICENSE_ID) return false;
  if (!isAllowlistedRuntimeId(record.runtimeId) || record.runtimeId !== expected?.runtimeId) return false;
  if (typeof record.acceptedAt !== 'string' || Number.isNaN(Date.parse(record.acceptedAt))) return false;
  if (expected?.licenseVersion && record.licenseVersion !== expected.licenseVersion) return false;
  if (expected?.licenseSha256) {
    if (typeof record.licenseSha256 !== 'string' || record.licenseSha256 !== expected.licenseSha256) {
      return false;
    }
  }
  return true;
}

/**
 * Verify a detached Ed25519 signature envelope over exact raw UTF-8 bytes
 * BEFORE calling JSON.parse on the signed document.
 */
export async function verifyDetachedSignature(
  payloadBytes,
  signatureEnvelope,
  trustedKeys = [],
  revokedKeyIds = []
) {
  if (!(payloadBytes instanceof Uint8Array)) {
    return { valid: false, reason: 'payloadBytes must be a Uint8Array' };
  }
  if (!signatureEnvelope || typeof signatureEnvelope !== 'object') {
    return { valid: false, reason: 'signature envelope must be an object' };
  }
  if (signatureEnvelope.formatVersion !== 1) {
    return { valid: false, reason: `unsupported signature formatVersion: ${String(signatureEnvelope.formatVersion)}` };
  }
  if (signatureEnvelope.algorithm !== 'Ed25519') {
    return { valid: false, reason: `unsupported signature algorithm: ${String(signatureEnvelope.algorithm)}` };
  }
  if (signatureEnvelope.encoding !== 'base64url-nopad') {
    return { valid: false, reason: `unsupported signature encoding: ${String(signatureEnvelope.encoding)}` };
  }
  const keyId = typeof signatureEnvelope.keyId === 'string' ? signatureEnvelope.keyId.trim() : '';
  if (!keyId) {
    return { valid: false, reason: 'signature envelope missing keyId' };
  }
  const revoked = new Set(revokedKeyIds);
  if (revoked.has(keyId)) {
    return { valid: false, reason: `signing key "${keyId}" has been revoked`, keyId };
  }
  const keyRecord = trustedKeys.find((k) => k && k.keyId === keyId && k.algorithm === 'Ed25519');
  if (!keyRecord) {
    return { valid: false, reason: `unknown signing keyId "${keyId}"`, keyId };
  }
  if (keyRecord.status === 'revoked') {
    return { valid: false, reason: `signing key "${keyId}" is marked revoked`, keyId };
  }
  if (keyRecord.status !== 'active' || !keyRecord.publicKeyBase64Url) {
    return { valid: false, reason: `signing key "${keyId}" is not active or has no public key`, keyId };
  }
  if (!HEX64_RE.test(String(signatureEnvelope.payloadSha256 ?? ''))) {
    return { valid: false, reason: 'signature envelope payloadSha256 is invalid', keyId };
  }
  const actualSha = await sha256Hex(payloadBytes);
  if (actualSha !== signatureEnvelope.payloadSha256) {
    return {
      valid: false,
      reason: `payload SHA-256 mismatch (expected ${signatureEnvelope.payloadSha256}, got ${actualSha})`,
      keyId,
    };
  }
  try {
    const pub = base64UrlToBytes(keyRecord.publicKeyBase64Url);
    const sig = base64UrlToBytes(signatureEnvelope.signature);
    const ok = await verifyEd25519Raw(pub, sig, payloadBytes);
    return ok
      ? { valid: true, reason: 'signature verified', keyId }
      : { valid: false, reason: `Ed25519 signature verification failed for key "${keyId}"`, keyId };
  } catch (err) {
    return {
      valid: false,
      reason: `signature verification error: ${err instanceof Error ? err.message : String(err)}`,
      keyId,
    };
  }
}

/**
 * Verify an Ed25519-signed commercial entitlement token.
 * Note: Entitlement tokens NEVER increase sandbox capabilities.
 */
export async function verifyEntitlementToken(token, trustedKeys = [], options) {
  let envelope = token;
  if (typeof token === 'string') {
    try {
      envelope = JSON.parse(token);
    } catch {
      return { valid: false, reason: 'entitlement token is not valid JSON' };
    }
  }
  if (!envelope || typeof envelope !== 'object' || Array.isArray(envelope)) {
    return { valid: false, reason: 'entitlement token must be an object' };
  }
  if (envelope.tokenVersion !== 1 || envelope.algorithm !== 'Ed25519') {
    return { valid: false, reason: 'unsupported entitlement token version or algorithm' };
  }
  const keyId = typeof envelope.keyId === 'string' ? envelope.keyId.trim() : '';
  if (!keyId) {
    return { valid: false, reason: 'entitlement token missing keyId' };
  }
  const revoked = new Set(options?.revokedKeyIds ?? []);
  if (revoked.has(keyId)) {
    return { valid: false, reason: `entitlement signing key "${keyId}" is revoked` };
  }
  const keyRecord = trustedKeys.find((k) => k && k.keyId === keyId && k.algorithm === 'Ed25519');
  if (!keyRecord || keyRecord.status !== 'active' || !keyRecord.publicKeyBase64Url) {
    return { valid: false, reason: `untrusted or inactive entitlement keyId "${keyId}"` };
  }

  let payloadBytes;
  let sigBytes;
  let pubBytes;
  try {
    payloadBytes = base64UrlToBytes(envelope.payloadBase64Url);
    sigBytes = base64UrlToBytes(envelope.signature);
    pubBytes = base64UrlToBytes(keyRecord.publicKeyBase64Url);
  } catch (err) {
    return { valid: false, reason: `malformed entitlement token encoding: ${err.message}` };
  }

  const sigOk = await verifyEd25519Raw(pubBytes, sigBytes, payloadBytes);
  if (!sigOk) {
    return { valid: false, reason: 'entitlement token Ed25519 signature mismatch' };
  }

  let claims;
  try {
    claims = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(payloadBytes));
  } catch {
    return { valid: false, reason: 'entitlement token payload is not valid UTF-8 JSON' };
  }

  if (!claims || typeof claims !== 'object' || Array.isArray(claims) || claims.tokenVersion !== 1) {
    return { valid: false, reason: 'invalid entitlement claims version' };
  }
  if (claims.licenseIdentifier !== PROPRIETARY_LICENSE_ID) {
    return { valid: false, reason: `unexpected licenseIdentifier "${String(claims.licenseIdentifier)}"` };
  }
  if (typeof claims.licenseId !== 'string' || !claims.licenseId || typeof claims.customerId !== 'string' || !claims.customerId) {
    return { valid: false, reason: 'entitlement claims missing licenseId or customerId' };
  }
  if (typeof claims.iss !== 'string' || !claims.iss) {
    return { valid: false, reason: 'entitlement claims missing issuer (iss)' };
  }
  if (options?.expectedIssuer && claims.iss !== options.expectedIssuer) {
    return { valid: false, reason: `entitlement issuer "${claims.iss}" does not match "${options.expectedIssuer}"` };
  }
  const PROD_CLASSES = new Set(['formlogic-hosted', 'commercial-self-hosted', 'enterprise', 'oem']);
  const DEV_CLASSES = new Set([...PROD_CLASSES, 'commercial-dev']);
  if (options?.usageMode === 'commercial-production' && !PROD_CLASSES.has(claims.usageClass)) {
    return {
      valid: false,
      reason: `entitlement usageClass "${String(claims.usageClass)}" does not authorize commercial-production`,
    };
  }
  if (options?.usageMode === 'commercial-dev' && !DEV_CLASSES.has(claims.usageClass)) {
    return {
      valid: false,
      reason: `entitlement usageClass "${String(claims.usageClass)}" does not authorize commercial-dev`,
    };
  }
  if (options?.audience && claims.aud !== options.audience) {
    return { valid: false, reason: `entitlement audience "${claims.aud}" does not match required "${options.audience}"` };
  }
  if (!Array.isArray(claims.allowedRuntimes) || !claims.allowedRuntimes.includes(options?.runtimeId)) {
    return { valid: false, reason: `entitlement does not authorize runtime "${options?.runtimeId}"` };
  }
  if (Array.isArray(options?.optionalModules) && options.optionalModules.length > 0) {
    if (!Array.isArray(claims.allowedModules)) {
      return {
        valid: false,
        reason: `entitlement does not declare allowedModules for requested module(s): ${options.optionalModules.join(', ')}`,
      };
    }
    const missing = options.optionalModules.filter((m) => !claims.allowedModules.includes(m));
    if (missing.length > 0) {
      return { valid: false, reason: `entitlement does not authorize optional module(s): ${missing.join(', ')}` };
    }
  }

  const now =
    options?.nowUnixSeconds !== undefined
      ? options.nowUnixSeconds
      : Math.floor(Date.now() / 1000);
  if (typeof now !== 'number' || !Number.isFinite(now)) {
    return { valid: false, reason: 'invalid evaluation timestamp' };
  }
  if (claims.nbf !== undefined) {
    if (typeof claims.nbf !== 'number' || !Number.isFinite(claims.nbf)) {
      return { valid: false, reason: 'entitlement token has invalid nbf timestamp' };
    }
    if (now < claims.nbf) {
      return { valid: false, reason: 'entitlement token is not yet valid (nbf)' };
    }
  }
  if (
    typeof claims.iat !== 'number' ||
    !Number.isFinite(claims.iat) ||
    typeof claims.exp !== 'number' ||
    !Number.isFinite(claims.exp) ||
    claims.exp <= claims.iat
  ) {
    return { valid: false, reason: 'entitlement token has invalid iat/exp timestamps' };
  }
  let inOfflineGrace = false;
  if (now > claims.exp) {
    const grace =
      options?.offline === true &&
      typeof claims.offlineGraceSeconds === 'number' &&
      Number.isFinite(claims.offlineGraceSeconds)
        ? Math.max(0, Math.min(2_592_000, claims.offlineGraceSeconds))
        : 0;
    if (grace > 0 && now <= claims.exp + grace) {
      inOfflineGrace = true;
    } else {
      return { valid: false, reason: 'entitlement token has expired' };
    }
  }

  if (Array.isArray(claims.allowedDomains) && claims.allowedDomains.length > 0) {
    const currentHost = normalizeHostname(options?.hostname ?? '');
    if (!currentHost) {
      return { valid: false, reason: 'entitlement token is domain-bound but no hostname was provided' };
    }
    const matched = claims.allowedDomains.some((rule) => hostnameMatchesRule(currentHost, rule));
    if (!matched) {
      return { valid: false, reason: `hostname "${currentHost}" is not authorized by entitlement allowedDomains` };
    }
  }

  return { valid: true, reason: inOfflineGrace ? 'entitlement verified (offline grace)' : 'entitlement verified', claims, inOfflineGrace };
}

/**
 * Evaluate whether launching a proprietary runtime extension is permitted under
 * LicenseRef-ZIPP-Runtime-Proprietary for the given host and usage mode.
 */
export async function evaluateRuntimeEntitlement(options) {
  const licensing = { ...DEFAULT_LICENSING_METADATA, ...(options.licensing || {}) };
  const notice = formatLicensingNotice(options.runtimeId, licensing, options.runtimeId === 'zipp-ios');

  if (!isAllowlistedRuntimeId(options.runtimeId)) {
    return {
      allowed: false,
      mode: 'denied',
      license: PROPRIETARY_LICENSE_ID,
      reason: `Unknown runtime identifier "${String(options.runtimeId)}".`,
      notice,
    };
  }

  const permittedHosts = new Set(licensing.permittedDevelopmentHosts || ['softn', 'oaiy']);

  if (options.usageMode === 'personal-noncommercial' || options.usageMode === 'educational') {
    if (licensing.nonCommercialDevelopment && permittedHosts.has(options.hostKind)) {
      return {
        allowed: true,
        mode: 'free-noncommercial',
        license: PROPRIETARY_LICENSE_ID,
        reason: `Permitted under the free non-commercial development licence for ${options.hostKind}.`,
        notice,
      };
    }
  }

  if (options.usageMode === 'commercial-evaluation') {
    if (licensing.commercialEvaluationPermitted !== false && permittedHosts.has(options.hostKind)) {
      const evalDays =
        Number.isInteger(licensing.commercialEvaluationDays) && licensing.commercialEvaluationDays > 0
          ? licensing.commercialEvaluationDays
          : DEFAULT_COMMERCIAL_EVALUATION_DAYS;
      return {
        allowed: true,
        mode: 'commercial-evaluation',
        license: PROPRIETARY_LICENSE_ID,
        reason: `Permitted for up to ${evalDays} days of internal, non-production commercial evaluation in ${options.hostKind}; commercial licence required before commencing any commercial use outside the permitted evaluation period.`,
        notice,
      };
    }
  }

  // Commercial dev / commercial production / FormLogic / self-hosted / OEM require a verified entitlement token.
  if (!options.token) {
    return {
      allowed: false,
      mode: 'denied',
      license: PROPRIETARY_LICENSE_ID,
      reason: `Commercial licence required for "${options.usageMode}" on host "${options.hostKind}". Obtain a licence at ${licensing.commercialLicensingUrl}.`,
      notice,
    };
  }

  const audienceMap = {
    softn: 'softn',
    oaiy: 'oaiy',
    formlogic: 'formlogic',
    'self-hosted': 'self-hosted',
    oem: 'oem',
  };

  const verified = await verifyEntitlementToken(options.token, options.trustedKeys ?? [], {
    runtimeId: options.runtimeId,
    audience: audienceMap[options.hostKind],
    hostname: options.hostname,
    optionalModules: options.optionalModules,
    revokedKeyIds: options.revokedKeyIds,
    nowUnixSeconds: options.nowUnixSeconds,
    offline: options.offline,
    usageMode: options.usageMode,
    expectedIssuer: options.expectedIssuer,
  });

  if (!verified.valid) {
    return {
      allowed: false,
      mode: 'denied',
      license: PROPRIETARY_LICENSE_ID,
      reason: `Commercial entitlement rejected: ${verified.reason}.`,
      notice,
    };
  }

  return {
    allowed: true,
    mode: 'commercial-entitled',
    license: PROPRIETARY_LICENSE_ID,
    reason: verified.reason,
    notice,
    claims: verified.claims,
    inOfflineGrace: verified.inOfflineGrace,
  };
}

/**
 * Lazily import a same-origin verified extension runtime adapter.
 * Enforces allowlisted runtime ID, API v1, safe relative entry path, and same-origin URL.
 */
export async function loadSameOriginAdapter(packBaseUrl, manifest, options = {}) {
  if (!manifest || typeof manifest !== 'object') {
    throw new Error('loadSameOriginAdapter requires a parsed RuntimeManifest');
  }
  if (!isAllowlistedRuntimeId(manifest.runtimeId)) {
    throw new Error(`Refusing non-allowlisted runtimeId "${String(manifest.runtimeId)}"`);
  }
  if (manifest.adapterApiVersion !== 1) {
    throw new Error(`Unsupported adapterApiVersion ${String(manifest.adapterApiVersion)} (expected 1)`);
  }
  if (manifest.license !== PROPRIETARY_LICENSE_ID) {
    throw new Error(`Manifest for ${manifest.runtimeId} missing required license "${PROPRIETARY_LICENSE_ID}"`);
  }
  if (typeof manifest.entry !== 'string' || !SAFE_REL_MODULE_RE.test(manifest.entry)) {
    throw new Error(`Unsafe runtime manifest entry path "${String(manifest.entry)}"`);
  }
  const normalizedBase = packBaseUrl.endsWith('/') ? packBaseUrl : `${packBaseUrl}/`;
  const entryUrl = new URL(manifest.entry, normalizedBase);
  if (entryUrl.protocol !== 'http:' && entryUrl.protocol !== 'https:') {
    throw new Error(`Refusing runtime adapter URL with disallowed protocol "${entryUrl.protocol}"`);
  }
  let expectedOrigin = null;
  if (typeof options.allowedOrigin === 'string' && options.allowedOrigin) {
    const parsedOrigin = new URL(options.allowedOrigin);
    if ((parsedOrigin.protocol === 'http:' || parsedOrigin.protocol === 'https:') && parsedOrigin.origin !== 'null') {
      expectedOrigin = parsedOrigin.origin;
    }
  } else if (typeof globalThis.location !== 'undefined') {
    const locOrigin = globalThis.location?.origin;
    if (locOrigin && locOrigin !== 'null') {
      const parsedOrigin = new URL(locOrigin);
      if (parsedOrigin.protocol === 'http:' || parsedOrigin.protocol === 'https:') {
        expectedOrigin = parsedOrigin.origin;
      }
    }
  }
  if (!expectedOrigin) {
    throw new Error(
      `Refusing runtime adapter URL "${entryUrl.href}" without a verifiable http(s) origin (pass options.allowedOrigin explicitly in opaque-origin/non-browser hosts)`
    );
  }
  if (entryUrl.origin !== expectedOrigin) {
    throw new Error(`Refusing cross-origin runtime adapter URL "${entryUrl.href}" (expected origin ${expectedOrigin})`);
  }
  const mod = await import(/* @vite-ignore */ entryUrl.href);
  if (typeof mod.createRuntimeAdapter !== 'function') {
    throw new Error(`Runtime adapter module ${manifest.entry} does not export createRuntimeAdapter()`);
  }
  const adapter = await mod.createRuntimeAdapter({ baseUrl: normalizedBase, manifest });
  if (!adapter || adapter.id !== manifest.runtimeId || adapter.apiVersion !== 1) {
    throw new Error(`Runtime adapter for ${manifest.runtimeId} returned invalid contract metadata`);
  }
  return adapter;
}
