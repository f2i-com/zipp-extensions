#!/usr/bin/env node
/**
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 f2i.com
 *
 * Ed25519 detached signing, verification, keygen, and entitlement-token CLI
 * using Node.js built-in `node:crypto` (zero external dependencies).
 *
 * Signs the EXACT raw UTF-8 bytes of a file (never re-serialized JSON) to
 * avoid canonicalization ambiguities. Signatures use base64url without padding.
 *
 * Usage:
 *   node scripts/sign-artifact.mjs keygen --key-id zipp-ext-release-2026-1 [--out-private key.pem] [--out-public pub.json]
 *   node scripts/sign-artifact.mjs sign --in runtime-manifest.json --out runtime-manifest.sig --key-id <id> (--private-key-file <pem> | --private-key-env <VAR>)
 *   node scripts/sign-artifact.mjs verify --in runtime-manifest.json --sig runtime-manifest.sig (--public-key <b64url> | --trusted-keys trusted-keys.json)
 *   node scripts/sign-artifact.mjs sign-entitlement --claims claims.json --out token.json --key-id <id> (--private-key-file <pem> | --private-key-env <VAR>)
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const SPKI_ED25519_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');

export function toBase64Url(bytes) {
  return Buffer.from(bytes).toString('base64url');
}

export function fromBase64Url(str) {
  if (typeof str !== 'string' || !/^[A-Za-z0-9_-]+$/.test(str)) {
    throw new Error('Invalid unpadded base64url string');
  }
  return Buffer.from(str, 'base64url');
}

export function sha256Hex(bytes) {
  return crypto.createHash('sha256').update(bytes).digest('hex');
}

export function extractRawEd25519PublicKey(publicKeyObj) {
  const spki = publicKeyObj.export({ type: 'spki', format: 'der' });
  if (spki.length !== 44 || !spki.subarray(0, 12).equals(SPKI_ED25519_PREFIX)) {
    throw new Error('Expected Ed25519 SPKI DER public key');
  }
  return spki.subarray(12);
}

export function publicKeyFromRawBase64Url(b64url) {
  const raw = fromBase64Url(b64url);
  if (raw.length !== 32) {
    throw new Error(`Ed25519 public key must be 32 bytes, got ${raw.length}`);
  }
  const der = Buffer.concat([SPKI_ED25519_PREFIX, raw]);
  return crypto.createPublicKey({ key: der, format: 'der', type: 'spki' });
}

export function generateKeyPair(keyId = 'zipp-ext-release-2026-1', purpose = 'release-signing') {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const rawPub = extractRawEd25519PublicKey(publicKey);
  const publicKeyBase64Url = toBase64Url(rawPub);
  const privateKeyPem = privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
  return {
    publicRecord: {
      keyId,
      algorithm: 'Ed25519',
      purpose,
      status: 'active',
      publicKeyBase64Url,
      validFrom: new Date().toISOString().replace(/\.\d{3}Z$/, 'Z'),
      validUntil: null,
    },
    privateKeyPem,
  };
}

export function signRawBytes(payloadBytes, privateKeyPem, keyId, signedAt = new Date().toISOString().replace(/\.\d{3}Z$/, 'Z')) {
  const buf = Buffer.from(payloadBytes);
  const privateKey = crypto.createPrivateKey({ key: privateKeyPem, format: 'pem' });
  if (privateKey.asymmetricKeyType !== 'ed25519') {
    throw new Error(`Expected Ed25519 private key, got ${privateKey.asymmetricKeyType}`);
  }
  const sig = crypto.sign(null, buf, privateKey);
  return {
    formatVersion: 1,
    algorithm: 'Ed25519',
    keyId,
    encoding: 'base64url-nopad',
    payloadSha256: sha256Hex(buf),
    signedAt,
    signature: toBase64Url(sig),
  };
}

export function verifyRawBytes(payloadBytes, sigEnvelope, trustedKeys, revokedKeyIds = []) {
  const buf = Buffer.from(payloadBytes);
  if (!sigEnvelope || typeof sigEnvelope !== 'object') {
    return { valid: false, reason: 'signature envelope is not an object' };
  }
  if (sigEnvelope.formatVersion !== 1 || sigEnvelope.algorithm !== 'Ed25519' || sigEnvelope.encoding !== 'base64url-nopad') {
    return { valid: false, reason: 'unsupported signature envelope header' };
  }
  const keyId = String(sigEnvelope.keyId || '').trim();
  if (!keyId) return { valid: false, reason: 'signature envelope missing keyId' };
  if (new Set(revokedKeyIds).has(keyId)) {
    return { valid: false, reason: `signing key "${keyId}" is revoked` };
  }
  const keyRec = trustedKeys.find((k) => k && k.keyId === keyId && k.algorithm === 'Ed25519');
  if (!keyRec) return { valid: false, reason: `unknown keyId "${keyId}"` };
  if (keyRec.status === 'revoked') return { valid: false, reason: `signing key "${keyId}" is revoked` };
  if (keyRec.status !== 'active' || !keyRec.publicKeyBase64Url) {
    return { valid: false, reason: `signing key "${keyId}" is not active` };
  }
  const actualSha = sha256Hex(buf);
  if (sigEnvelope.payloadSha256 !== actualSha) {
    return { valid: false, reason: `payload SHA-256 mismatch (expected ${sigEnvelope.payloadSha256}, got ${actualSha})` };
  }
  try {
    const pub = publicKeyFromRawBase64Url(keyRec.publicKeyBase64Url);
    const sig = fromBase64Url(sigEnvelope.signature);
    if (sig.length !== 64) return { valid: false, reason: 'invalid Ed25519 signature length' };
    const ok = crypto.verify(null, buf, pub, sig);
    return ok ? { valid: true, reason: 'verified', keyId } : { valid: false, reason: 'Ed25519 signature mismatch' };
  } catch (err) {
    return { valid: false, reason: err instanceof Error ? err.message : String(err) };
  }
}

export function signEntitlementClaims(claims, privateKeyPem, keyId) {
  const payloadBytes = Buffer.from(JSON.stringify(claims), 'utf8');
  const privateKey = crypto.createPrivateKey({ key: privateKeyPem, format: 'pem' });
  if (privateKey.asymmetricKeyType !== 'ed25519') {
    throw new Error(`Expected Ed25519 private key, got ${privateKey.asymmetricKeyType}`);
  }
  const sig = crypto.sign(null, payloadBytes, privateKey);
  return {
    tokenVersion: 1,
    algorithm: 'Ed25519',
    keyId,
    payloadBase64Url: toBase64Url(payloadBytes),
    signature: toBase64Url(sig),
  };
}

function getOpt(args, flag) {
  const i = args.indexOf(flag);
  return i >= 0 ? args[i + 1] : undefined;
}

function readPrivateKey(args) {
  const file = getOpt(args, '--private-key-file');
  if (file) return fs.readFileSync(file, 'utf8');
  const envName = getOpt(args, '--private-key-env');
  if (envName) {
    const val = process.env[envName];
    if (!val || !val.trim()) throw new Error(`Environment variable ${envName} is empty or unset`);
    return val.includes('\\n') && !val.includes('\n') ? val.replace(/\\n/g, '\n') : val;
  }
  throw new Error('Specify --private-key-file <pem> or --private-key-env <VAR>');
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const [cmd, ...args] = process.argv.slice(2);
  try {
    if (cmd === 'keygen') {
      const keyId = getOpt(args, '--key-id') || 'zipp-ext-release-2026-1';
      const purpose = getOpt(args, '--purpose') || 'release-signing';
      const outPriv = getOpt(args, '--out-private');
      const outPub = getOpt(args, '--out-public');
      const { publicRecord, privateKeyPem } = generateKeyPair(keyId, purpose);
      if (outPriv) {
        fs.mkdirSync(path.dirname(path.resolve(outPriv)), { recursive: true });
        fs.writeFileSync(outPriv, privateKeyPem, { encoding: 'utf8', mode: 0o600 });
        console.error(`Wrote private key (KEEP SECRET, NEVER COMMIT) to ${outPriv}`);
      } else {
        console.error('Refusing to print raw private key to stdout; pass --out-private <path>.');
        process.exit(2);
      }
      if (outPub) {
        fs.mkdirSync(path.dirname(path.resolve(outPub)), { recursive: true });
        fs.writeFileSync(outPub, `${JSON.stringify(publicRecord, null, 2)}\n`, 'utf8');
      }
      console.log(JSON.stringify(publicRecord, null, 2));
    } else if (cmd === 'sign') {
      const input = getOpt(args, '--in');
      const output = getOpt(args, '--out') || `${input}.sig`;
      const keyId = getOpt(args, '--key-id');
      if (!input || !keyId) throw new Error('sign requires --in <file> and --key-id <id>');
      const pem = readPrivateKey(args);
      const envelope = signRawBytes(fs.readFileSync(input), pem, keyId);
      fs.writeFileSync(output, `${JSON.stringify(envelope, null, 2)}\n`, 'utf8');
      console.log(`Signed ${input} -> ${output} (keyId=${keyId}, sha256=${envelope.payloadSha256})`);
    } else if (cmd === 'verify') {
      const input = getOpt(args, '--in');
      const sigPath = getOpt(args, '--sig') || `${input}.sig`;
      const pubB64 = getOpt(args, '--public-key');
      const keysFile = getOpt(args, '--trusted-keys');
      if (!input || !fs.existsSync(sigPath)) throw new Error('verify requires --in <file> and --sig <file>');
      const envelope = JSON.parse(fs.readFileSync(sigPath, 'utf8'));
      let keys = [];
      let revoked = [];
      if (pubB64) {
        keys = [{ keyId: envelope.keyId, algorithm: 'Ed25519', status: 'active', publicKeyBase64Url: pubB64 }];
      } else if (keysFile) {
        const parsed = JSON.parse(fs.readFileSync(keysFile, 'utf8'));
        keys = [...(parsed.keys ?? []), ...(parsed.trustedKeys ?? [])];
        revoked = parsed.revokedKeys ?? [];
      } else {
        throw new Error('verify requires --public-key <b64url> or --trusted-keys <json>');
      }
      const res = verifyRawBytes(fs.readFileSync(input), envelope, keys, revoked);
      if (!res.valid) {
        console.error(`FAIL: ${res.reason}`);
        process.exit(1);
      }
      console.log(`OK: ${input} verified with keyId=${res.keyId}`);
    } else if (cmd === 'sign-entitlement') {
      const claimsPath = getOpt(args, '--claims');
      const output = getOpt(args, '--out');
      const keyId = getOpt(args, '--key-id');
      if (!claimsPath || !output || !keyId) {
        throw new Error('sign-entitlement requires --claims <json> --out <json> --key-id <id>');
      }
      const claims = JSON.parse(fs.readFileSync(claimsPath, 'utf8'));
      const pem = readPrivateKey(args);
      const token = signEntitlementClaims(claims, pem, keyId);
      fs.writeFileSync(output, `${JSON.stringify(token, null, 2)}\n`, 'utf8');
      console.log(`Signed entitlement token -> ${output} (keyId=${keyId}, licenseId=${claims.licenseId})`);
    } else {
      console.error('Usage: sign-artifact.mjs <keygen|sign|verify|sign-entitlement> [options]');
      process.exit(2);
    }
  } catch (err) {
    console.error(`sign-artifact: ${err instanceof Error ? err.message : String(err)}`);
    process.exit(1);
  }
}
