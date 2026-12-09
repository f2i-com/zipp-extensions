#!/usr/bin/env node
/**
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 f2i.com
 *
 * Verifies registry.json schema, license identifiers, SHA-256 formats,
 * monotonic sequence floor, optional detached Ed25519 signature (registry.sig),
 * and ensures no compiled binaries or proprietary source are committed in git.
 *
 * Usage:
 *   node scripts/verify-registry.mjs [--registry registry.json] [--sig registry.sig] [--trusted-keys trusted-keys.json] [--min-sequence N] [--require-signature] [--check-tree]
 */

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { verifyRawBytes, sha256Hex } from './sign-artifact.mjs';
import { ALLOWLISTED_RUNTIMES, PROPRIETARY_LICENSE, validateLicensingObject } from './verify-pack.mjs';

const HEX64_RE = /^[0-9a-f]{64}$/;
const SEMVER_RE = /^[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?$/;
const LICENSE_VERSION_RE = /^[0-9]+\.[0-9]+(?:\.[0-9]+)?(?:-[0-9A-Za-z.-]+)?$/;
const TAG_RE = /^(dotnet|flash|android|ios|bi|office)-v[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?$/;
const REPO_URL_RE = /^https:\/\/github\.com\/[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/;

const TAG_PREFIX = {
  'zipp-dotnet': 'dotnet-v',
  'zipp-flash': 'flash-v',
  'zipp-android': 'android-v',
  'zipp-ios': 'ios-v',
  'zipp-bi': 'bi-v',
  'zipp-office': 'office-v',
};

function validateReleaseRecord(runtimeId, rec, errors, label) {
  if (!rec || typeof rec !== 'object' || Array.isArray(rec)) {
    errors.push(`${label} must be an object`);
    return;
  }
  if (!SEMVER_RE.test(String(rec.version ?? ''))) errors.push(`${label}.version invalid`);
  if (!Number.isInteger(rec.adapterApiVersion) || rec.adapterApiVersion < 1) {
    errors.push(`${label}.adapterApiVersion must be positive integer`);
  }
  if (!TAG_RE.test(String(rec.tag ?? '')) || !String(rec.tag).startsWith(TAG_PREFIX[runtimeId])) {
    errors.push(`${label}.tag "${String(rec.tag)}" must start with ${TAG_PREFIX[runtimeId]}`);
  }
  if (rec.tag !== `${TAG_PREFIX[runtimeId]}${rec.version}`) {
    errors.push(`${label}.tag "${rec.tag}" does not match version "${rec.version}"`);
  }
  if (typeof rec.archiveFile !== 'string' || !rec.archiveFile.endsWith('.zip')) {
    errors.push(`${label}.archiveFile must be a .zip filename`);
  }
  if (!Number.isInteger(rec.archiveBytes) || rec.archiveBytes <= 0) {
    errors.push(`${label}.archiveBytes must be a positive integer`);
  }
  for (const field of ['archiveSha256', 'manifestSha256', 'sumsSha256']) {
    if (!HEX64_RE.test(String(rec[field] ?? ''))) {
      errors.push(`${label}.${field} must be 64-char lowercase hex SHA-256`);
    }
  }
  if (!Array.isArray(rec.formats) || rec.formats.length === 0) {
    errors.push(`${label}.formats must be a non-empty array`);
  }
  if (rec.license !== PROPRIETARY_LICENSE) {
    errors.push(`${label}.license must be "${PROPRIETARY_LICENSE}"`);
  }
  if (
    rec.licenseVersion !== undefined &&
    (typeof rec.licenseVersion !== 'string' || !LICENSE_VERSION_RE.test(rec.licenseVersion))
  ) {
    errors.push(`${label}.licenseVersion "${String(rec.licenseVersion)}" is invalid`);
  }
  if (
    rec.licenseSha256 !== undefined &&
    (typeof rec.licenseSha256 !== 'string' || !HEX64_RE.test(rec.licenseSha256))
  ) {
    errors.push(`${label}.licenseSha256 must be 64-char lowercase hex SHA-256`);
  }
  validateLicensingObject(rec.licensing, errors, `${label}.licensing`);
  if (typeof rec.experimental !== 'boolean') {
    errors.push(`${label}.experimental must be boolean`);
  }
  if (runtimeId === 'zipp-ios' && rec.experimental !== true) {
    errors.push(`${label}.experimental must be true for zipp-ios`);
  }
}

export function verifyRegistryBytes(registryBytes, options = {}) {
  const errors = [];
  const registrySha256 = sha256Hex(registryBytes);

  if (options.signatureEnvelope) {
    const res = verifyRawBytes(
      registryBytes,
      options.signatureEnvelope,
      options.trustedKeys ?? [],
      options.revokedKeyIds ?? []
    );
    if (!res.valid) errors.push(`registry.sig failed: ${res.reason}`);
  } else if (options.requireSignature) {
    errors.push('registry.sig is required but not provided');
  }

  let reg;
  try {
    reg = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(registryBytes));
  } catch {
    return { ok: false, errors: [...errors, 'registry.json is not valid UTF-8 JSON'], registrySha256 };
  }

  if (!reg || typeof reg !== 'object' || Array.isArray(reg)) {
    return { ok: false, errors: [...errors, 'registry.json must be an object'], registrySha256 };
  }
  if (reg.schemaVersion !== 1) errors.push('schemaVersion must be 1');
  if (!Number.isInteger(reg.sequence) || reg.sequence < 1) errors.push('sequence must be integer >= 1');
  if (typeof options.minSequence === 'number' && reg.sequence < options.minSequence) {
    errors.push(`sequence regression: ${reg.sequence} < minSequence ${options.minSequence}`);
  }
  if (typeof reg.updatedAt !== 'string' || Number.isNaN(Date.parse(reg.updatedAt))) {
    errors.push('updatedAt must be ISO-8601 date-time');
  }
  if (!REPO_URL_RE.test(String(reg.repository ?? ''))) {
    errors.push('repository must be a valid https://github.com/<owner>/<repo> URL');
  }
  if (reg.license !== PROPRIETARY_LICENSE) {
    errors.push(`license must be "${PROPRIETARY_LICENSE}"`);
  }
  if (
    reg.licenseVersion !== undefined &&
    (typeof reg.licenseVersion !== 'string' || !LICENSE_VERSION_RE.test(reg.licenseVersion))
  ) {
    errors.push(`licenseVersion "${String(reg.licenseVersion)}" is invalid`);
  }
  if (
    reg.licenseSha256 !== undefined &&
    (typeof reg.licenseSha256 !== 'string' || !HEX64_RE.test(reg.licenseSha256))
  ) {
    errors.push('licenseSha256 must be 64-char lowercase hex SHA-256');
  }
  validateLicensingObject(reg.licensing, errors);

  if (!reg.runtimes || typeof reg.runtimes !== 'object' || Array.isArray(reg.runtimes)) {
    errors.push('runtimes must be an object');
  } else {
    for (const [id, entry] of Object.entries(reg.runtimes)) {
      if (!ALLOWLISTED_RUNTIMES.has(id)) {
        errors.push(`non-allowlisted runtime key "${id}"`);
        continue;
      }
      validateReleaseRecord(id, entry, errors, `runtimes.${id}`);
      if (entry.releases !== undefined) {
        if (!entry.releases || typeof entry.releases !== 'object' || Array.isArray(entry.releases)) {
          errors.push(`runtimes.${id}.releases must be an object`);
        } else {
          for (const [ver, relRec] of Object.entries(entry.releases)) {
            if (relRec.version !== ver) errors.push(`runtimes.${id}.releases.${ver}.version mismatch`);
            validateReleaseRecord(id, relRec, errors, `runtimes.${id}.releases.${ver}`);
          }
        }
      }
    }
  }

  return { ok: errors.length === 0, errors, registrySha256, registry: reg };
}

function checkCleanRepoTree(repoDir) {
  const problems = [];
  const forbiddenExt = new Set(['.wasm', '.br', '.gz', '.zip', '.rs', '.pem', '.key', '.exe', '.dll', '.apk', '.dex', '.ipa', '.swf', '.abf', '.pbix', '.pbit', '.mdb', '.accdb', '.xlsx', '.xlsm', '.xlsb', '.xls']);
  const walk = (dir) => {
    for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
      if (ent.name === '.git' || ent.name === 'node_modules' || ent.name === 'dist' || ent.name === '.cache' || ent.name === '.tmp') continue;
      const full = path.join(dir, ent.name);
      if (ent.isDirectory()) walk(full);
      else if (ent.isFile()) {
        const ext = path.extname(ent.name).toLowerCase();
        if (forbiddenExt.has(ext) || ent.name === 'Cargo.toml' || ent.name === 'Cargo.lock') {
          problems.push(`Disallowed binary/source file in public git tree: ${path.relative(repoDir, full)}`);
        }
      }
    }
  };
  walk(repoDir);
  if (fs.existsSync(path.join(repoDir, 'LICENSE'))) {
    problems.push('Found top-level LICENSE file; keep separate LICENSE-SDK and LICENSE-RUNTIMES.txt to avoid misleading repository-wide licence claims.');
  }
  for (const required of ['LICENSE-SDK', 'LICENSE-RUNTIMES.txt', 'THIRD-PARTY-NOTICES.txt', 'registry.json', 'trusted-keys.json']) {
    if (!fs.existsSync(path.join(repoDir, required))) {
      problems.push(`Missing required repository file: ${required}`);
    }
  }
  return problems;
}

function getOpt(args, flag) {
  const i = args.indexOf(flag);
  return i >= 0 ? args[i + 1] : undefined;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const args = process.argv.slice(2);
  const rootDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
  const regPath = path.resolve(getOpt(args, '--registry') ?? path.join(rootDir, 'registry.json'));
  const sigPath = getOpt(args, '--sig') ? path.resolve(getOpt(args, '--sig')) : path.join(rootDir, 'registry.sig');
  const keysPath = path.resolve(getOpt(args, '--trusted-keys') ?? path.join(rootDir, 'trusted-keys.json'));
  const minSeq = getOpt(args, '--min-sequence') ? Number(getOpt(args, '--min-sequence')) : undefined;
  const requireSignature = args.includes('--require-signature');
  const checkTree = args.includes('--check-tree');

  let signatureEnvelope = null;
  let trustedKeys = [];
  let revokedKeyIds = [];
  if (fs.existsSync(sigPath)) {
    signatureEnvelope = JSON.parse(fs.readFileSync(sigPath, 'utf8'));
    const k = JSON.parse(fs.readFileSync(keysPath, 'utf8'));
    trustedKeys = k.keys ?? [];
    revokedKeyIds = k.revokedKeys ?? [];
  }

  const res = verifyRegistryBytes(fs.readFileSync(regPath), {
    signatureEnvelope,
    trustedKeys,
    revokedKeyIds,
    minSequence: minSeq,
    requireSignature,
  });

  if (checkTree) {
    res.errors.push(...checkCleanRepoTree(rootDir));
    res.ok = res.errors.length === 0;
  }

  if (res.ok) {
    const count = Object.keys(res.registry.runtimes || {}).length;
    console.log(`PASS: ${path.basename(regPath)} (seq=${res.registry.sequence}, runtimes=${count}, sha256=${res.registrySha256.slice(0, 12)}..., signed=${Boolean(signatureEnvelope)})`);
  } else {
    console.error(`FAIL: ${path.basename(regPath)}`);
    for (const e of res.errors) console.error(`  - ${e}`);
    process.exit(1);
  }
}
