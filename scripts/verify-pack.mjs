#!/usr/bin/env node
/**
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 f2i.com
 *
 * Strict verifier for ZIPP runtime extension release packs (.zip).
 * Uses Node.js built-ins ONLY (no npm dependencies).
 *
 * Enforces:
 *  - Safe ZIP structure (no traversal, no absolute paths, no backslashes, no NUL/control chars,
 *    no duplicate entries, no case-insensitive path collisions, entry count limit,
 *    per-file and total uncompressed byte limits, compression ratio bomb protection)
 *  - Forbidden-file scan (no src/, .rs, Cargo.toml, Cargo.lock, .git/, .map, .pdb, .pem, .key,
 *    third-party test corpora, private architecture docs)
 *  - Lightweight secret-pattern scan across text files
 *  - runtime-manifest.json schema, LicenseRef-ZIPP-Runtime-Proprietary + licensing metadata,
 *    default-deny capabilities, required LICENSE.txt & THIRD-PARTY-NOTICES.txt
 *  - Complete bidirectional inventory match (every file listed in manifest matches bytes+SHA-256,
 *    zero unexpected files in archive, no self-referential runtime-manifest.json hash)
 *  - Optional detached Ed25519 signature verification (before JSON.parse)
 *  - Optional SHA256SUMS verification
 *
 * Usage:
 *   node scripts/verify-pack.mjs <pack.zip> [--sig runtime-manifest.sig --trusted-keys trusted-keys.json] [--sums SHA256SUMS] [--require-signature] [--expected-runtime zipp-dotnet] [--expected-version 0.0.1] [--json]
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import zlib from 'node:zlib';
import { verifyRawBytes } from './sign-artifact.mjs';

export const ALLOWLISTED_RUNTIMES = new Set(['zipp-dotnet', 'zipp-flash', 'zipp-android', 'zipp-ios', 'zipp-bi', 'zipp-office']);
export const PROPRIETARY_LICENSE = 'LicenseRef-ZIPP-Runtime-Proprietary';

export const PACK_LIMITS = Object.freeze({
  maxEntries: 256,
  maxSingleFileBytes: 64 * 1024 * 1024,
  maxTotalExpandedBytes: 128 * 1024 * 1024,
  maxCompressionRatio: 200,
});

const HEX64_RE = /^[0-9a-f]{64}$/;
const COMMIT40_RE = /^[0-9a-f]{40}$/;
const SEMVER_RE = /^[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?$/;
const LICENSE_VERSION_RE = /^[0-9]+\.[0-9]+(?:\.[0-9]+)?(?:-[0-9A-Za-z.-]+)?$/;
const UNSAFE_SEGMENTS = new Set(['', '.', '..', '__proto__', 'constructor', 'prototype']);

const FORBIDDEN_PATH_PATTERNS = [
  /(?:^|\/)\.git(?:\/|$)/i,
  /(?:^|\/)\.github(?:\/|$)/i,
  /(?:^|\/)src(?:\/|$)/i,
  /(?:^|\/)crates(?:\/|$)/i,
  /(?:^|\/)target(?:\/|$)/i,
  /(?:^|\/)node_modules(?:\/|$)/i,
  /(?:^|\/)fixtures(?:\/|$)/i,
  /(?:^|\/)third-party-(?:apps|apks)(?:\/|$)/i,
  /(?:^|\/)pkg-compiler(?:\/|$)/i,
  /(?:^|\/)pkg-decompiler(?:\/|$)/i,
  /(?:^|\/)pkg-build(?:\/|$)/i,
  /(?:^|\/)toolchain(?:\/|$)/i,
  /\.rs$/i,
  /(?:^|\/)Cargo\.(?:toml|lock)$/i,
  /\.map$/i,
  /\.pdb$/i,
  /\.dwp$/i,
  /\.pem$/i,
  /\.key$/i,
  /\.priv$/i,
  /\.p12$/i,
  /\.pfx$/i,
  /(?:^|\/)\.env(?:\.|$)/i,
  /\.(?:exe|dll|apk|dex|ipa|swf|abf|pbix|pbit|mdb|accdb|xlsx|xlsm|xlsb|xls)$/i,
];

const SECRET_PATTERNS = [
  { name: 'private-key-header', re: /-----BEGIN (?:[A-Z ]+ )?PRIVATE KEY-----/ },
  { name: 'github-pat', re: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b/ },
  { name: 'github-fine-pat', re: /\bgithub_pat_[A-Za-z0-9_]{30,}\b/ },
  { name: 'aws-access-key', re: /\bAKIA[0-9A-Z]{16}\b/ },
];

const TEXT_SCAN_EXT = new Set(['.js', '.mjs', '.css', '.json', '.txt', '.md', '.ts', '.svg', '.html']);

export function sha256Hex(bytes) {
  return crypto.createHash('sha256').update(bytes).digest('hex');
}

export function validateNormalizedPackPath(name) {
  if (typeof name !== 'string' || !name) return 'empty entry path';
  if (name.startsWith('/') || name.includes('\\')) return `non-normalized path "${name}"`;
  if (name.includes(':')) return `drive/scheme colon in path "${name}"`;
  // eslint-disable-next-line no-control-regex
  if (/[\u0000-\u001f\u007f]/.test(name)) return `control character in path "${name}"`;
  if (name.length > 512) return `path exceeds 512 characters: "${name.slice(0, 64)}..."`;
  const parts = name.split('/');
  for (const part of parts) {
    if (UNSAFE_SEGMENTS.has(part)) return `unsafe path segment "${part}" in "${name}"`;
  }
  return null;
}

/**
 * Minimal hardened ZIP reader using built-in node:zlib.
 * Supports Store (0) and Deflate (8), verifies CRC-32, rejects ZIP64 oversize,
 * path traversal, duplicates, case collisions, symlinks, and decompression bombs.
 */
export function readZipSafe(zipBuffer, limits = PACK_LIMITS) {
  const buf = Buffer.isBuffer(zipBuffer) ? zipBuffer : Buffer.from(zipBuffer);
  if (buf.length < 22) throw new Error('Archive too small to be a valid ZIP');

  // Locate End of Central Directory (EOCD) scanning backwards up to 64KB comment.
  const minOffset = Math.max(0, buf.length - 65557);
  let eocd = -1;
  for (let i = buf.length - 22; i >= minOffset; i -= 1) {
    if (buf.readUInt32LE(i) === 0x06054b50) {
      const commentLen = buf.readUInt16LE(i + 20);
      if (i + 22 + commentLen === buf.length) {
        eocd = i;
        break;
      }
    }
  }
  if (eocd < 0) throw new Error('ZIP End of Central Directory not found');

  const diskNo = buf.readUInt16LE(eocd + 4);
  const cdDisk = buf.readUInt16LE(eocd + 6);
  const totalEntries = buf.readUInt16LE(eocd + 10);
  const cdSize = buf.readUInt32LE(eocd + 12);
  const cdOffset = buf.readUInt32LE(eocd + 16);

  if (diskNo !== 0 || cdDisk !== 0) throw new Error('Multi-disk ZIP archives are rejected');
  if (totalEntries === 0xffff || cdSize === 0xffffffff || cdOffset === 0xffffffff) {
    throw new Error('ZIP64 archives exceed pack size policy');
  }
  if (totalEntries > limits.maxEntries) {
    throw new Error(`Archive contains ${totalEntries} entries (limit ${limits.maxEntries})`);
  }
  if (cdOffset + cdSize > eocd) {
    throw new Error('ZIP Central Directory bounds exceed archive size');
  }

  const files = new Map();
  const seenLower = new Map();
  let totalExpanded = 0;
  let pos = cdOffset;

  for (let i = 0; i < totalEntries; i += 1) {
    if (pos + 46 > cdOffset + cdSize || buf.readUInt32LE(pos) !== 0x02014b50) {
      throw new Error(`Invalid ZIP central directory header at entry ${i}`);
    }
    const versionMadeBy = buf.readUInt16LE(pos + 4);
    const flags = buf.readUInt16LE(pos + 8);
    const method = buf.readUInt16LE(pos + 10);
    const expectedCrc = buf.readUInt32LE(pos + 16);
    const compSize = buf.readUInt32LE(pos + 20);
    const uncompSize = buf.readUInt32LE(pos + 24);
    const nameLen = buf.readUInt16LE(pos + 28);
    const extraLen = buf.readUInt16LE(pos + 30);
    const commentLen = buf.readUInt16LE(pos + 32);
    const extAttrs = buf.readUInt32LE(pos + 38);
    const localOffset = buf.readUInt32LE(pos + 42);

    if ((flags & 0x01) !== 0) throw new Error('Encrypted ZIP entries are forbidden');
    const nameEnd = pos + 46 + nameLen;
    if (nameEnd + extraLen + commentLen > cdOffset + cdSize) {
      throw new Error(`Truncated central directory entry ${i}`);
    }
    const rawName = buf.subarray(pos + 46, nameEnd);
    let name;
    try {
      name = new TextDecoder('utf-8', { fatal: true }).decode(rawName);
    } catch {
      throw new Error(`Entry ${i} filename is not valid UTF-8`);
    }
    pos = nameEnd + extraLen + commentLen;

    // Reject UNIX symlinks (0o120000)
    const unixMode = (versionMadeBy >> 8) === 3 ? (extAttrs >>> 16) & 0o170000 : 0;
    if (unixMode === 0o120000) {
      throw new Error(`Symbolic link entry forbidden: "${name}"`);
    }

    if (name.endsWith('/')) continue;

    const pathErr = validateNormalizedPackPath(name);
    if (pathErr) throw new Error(pathErr);

    const lower = name.toLowerCase();
    if (files.has(name)) throw new Error(`Duplicate archive entry "${name}"`);
    if (seenLower.has(lower)) {
      throw new Error(`Case-insensitive path collision: "${name}" vs "${seenLower.get(lower)}"`);
    }
    seenLower.set(lower, name);

    if (uncompSize > limits.maxSingleFileBytes) {
      throw new Error(`Entry "${name}" declares ${uncompSize} bytes (limit ${limits.maxSingleFileBytes})`);
    }
    if (totalExpanded + uncompSize > limits.maxTotalExpandedBytes) {
      throw new Error(`Archive expanded size exceeds limit ${limits.maxTotalExpandedBytes}`);
    }
    if (compSize > 0 && uncompSize / compSize > limits.maxCompressionRatio && uncompSize > 1024 * 1024) {
      throw new Error(`Entry "${name}" compression ratio exceeds bomb threshold (${limits.maxCompressionRatio}x)`);
    }

    if (localOffset + 30 > cdOffset || buf.readUInt32LE(localOffset) !== 0x04034b50) {
      throw new Error(`Invalid local file header for "${name}"`);
    }
    const lNameLen = buf.readUInt16LE(localOffset + 26);
    const lExtraLen = buf.readUInt16LE(localOffset + 28);
    const dataStart = localOffset + 30 + lNameLen + lExtraLen;
    const dataEnd = dataStart + compSize;
    if (dataEnd > cdOffset) throw new Error(`Truncated payload for "${name}"`);
    const compressed = buf.subarray(dataStart, dataEnd);

    let inflated;
    if (method === 0) {
      if (compSize !== uncompSize) throw new Error(`Stored entry "${name}" size mismatch`);
      inflated = Buffer.from(compressed);
    } else if (method === 8) {
      inflated = zlib.inflateRawSync(compressed, { maxOutputLength: limits.maxSingleFileBytes });
    } else {
      throw new Error(`Unsupported ZIP compression method ${method} for "${name}"`);
    }

    if (inflated.length !== uncompSize) {
      throw new Error(`Entry "${name}" inflated size ${inflated.length} != declared ${uncompSize}`);
    }
    const actualCrc = zlib.crc32(inflated) >>> 0;
    if (actualCrc !== expectedCrc) {
      throw new Error(`CRC-32 mismatch for "${name}" (expected ${expectedCrc.toString(16)}, got ${actualCrc.toString(16)})`);
    }

    totalExpanded += inflated.length;
    if (totalExpanded > limits.maxTotalExpandedBytes) {
      throw new Error(`Actual archive expanded size exceeds limit ${limits.maxTotalExpandedBytes}`);
    }
    files.set(name, inflated);
  }

  return { files, totalExpanded };
}

export function validateLicensingObject(licensing, errors, prefix = 'licensing') {
  if (!licensing || typeof licensing !== 'object' || Array.isArray(licensing)) {
    errors.push(`${prefix} must be an object`);
    return;
  }
  if (typeof licensing.nonCommercialDevelopment !== 'boolean') {
    errors.push(`${prefix}.nonCommercialDevelopment must be boolean`);
  }
  if (!Array.isArray(licensing.permittedDevelopmentHosts) || licensing.permittedDevelopmentHosts.length === 0) {
    errors.push(`${prefix}.permittedDevelopmentHosts must be a non-empty array`);
  } else {
    for (const h of licensing.permittedDevelopmentHosts) {
      if (h !== 'softn' && h !== 'oaiy') {
        errors.push(`${prefix}.permittedDevelopmentHosts contains invalid host "${String(h)}"`);
      }
    }
  }
  if (licensing.commercialLicenseRequired !== true) {
    errors.push(`${prefix}.commercialLicenseRequired must be true`);
  }
  if (typeof licensing.commercialLicensingUrl !== 'string' || !/^https:\/\//.test(licensing.commercialLicensingUrl)) {
    errors.push(`${prefix}.commercialLicensingUrl must be an https:// URL`);
  }
  if (licensing.redistributionRequiresPermission !== true) {
    errors.push(`${prefix}.redistributionRequiresPermission must be true`);
  }
  if (licensing.sourceAvailable !== false) {
    errors.push(`${prefix}.sourceAvailable must be false`);
  }
  if (
    licensing.commercialEvaluationDays !== undefined &&
    (!Number.isInteger(licensing.commercialEvaluationDays) ||
      licensing.commercialEvaluationDays < 0 ||
      licensing.commercialEvaluationDays > 365)
  ) {
    errors.push(`${prefix}.commercialEvaluationDays must be an integer between 0 and 365`);
  }
  if (
    licensing.publicHostingRequiresLicense !== undefined &&
    typeof licensing.publicHostingRequiresLicense !== 'boolean'
  ) {
    errors.push(`${prefix}.publicHostingRequiresLicense must be boolean`);
  }
  if (
    licensing.licensor !== undefined &&
    (typeof licensing.licensor !== 'string' || !licensing.licensor.trim())
  ) {
    errors.push(`${prefix}.licensor must be a non-empty string`);
  }
  if (
    licensing.licenseUrl !== undefined &&
    (typeof licensing.licenseUrl !== 'string' || !/^https:\/\//.test(licensing.licenseUrl))
  ) {
    errors.push(`${prefix}.licenseUrl must be an https:// URL`);
  }
}

export function validateRuntimeManifest(manifest) {
  const errors = [];
  if (!manifest || typeof manifest !== 'object' || Array.isArray(manifest)) {
    return ['runtime-manifest.json must be a JSON object'];
  }
  if (manifest.manifestSchemaVersion !== 1) errors.push('manifestSchemaVersion must be 1');
  if (!ALLOWLISTED_RUNTIMES.has(manifest.runtimeId)) {
    errors.push(`runtimeId "${String(manifest.runtimeId)}" is not allowlisted`);
  }
  if (typeof manifest.displayName !== 'string' || !manifest.displayName.trim()) {
    errors.push('displayName must be a non-empty string');
  }
  if (!SEMVER_RE.test(String(manifest.runtimeVersion ?? ''))) {
    errors.push(`runtimeVersion "${String(manifest.runtimeVersion)}" is not valid SemVer`);
  }
  if (!Number.isInteger(manifest.adapterApiVersion) || manifest.adapterApiVersion < 1) {
    errors.push('adapterApiVersion must be a positive integer');
  }
  if (!COMMIT40_RE.test(String(manifest.sourceCommit ?? ''))) {
    errors.push('sourceCommit must be a 40-character lowercase hex SHA');
  }
  if (typeof manifest.generatedAt !== 'string' || Number.isNaN(Date.parse(manifest.generatedAt))) {
    errors.push('generatedAt must be an ISO-8601 date-time string');
  }
  if (!manifest.internalEngines || typeof manifest.internalEngines !== 'object' || Array.isArray(manifest.internalEngines)) {
    errors.push('internalEngines must be an object');
  }
  if (!Array.isArray(manifest.supportedInputKinds) || manifest.supportedInputKinds.length === 0) {
    errors.push('supportedInputKinds must be a non-empty array');
  }
  if (!Array.isArray(manifest.requiredHostApis)) {
    errors.push('requiredHostApis must be an array');
  }
  if (manifest.license !== PROPRIETARY_LICENSE) {
    errors.push(`license must be "${PROPRIETARY_LICENSE}" (got "${String(manifest.license)}")`);
  }
  if (
    manifest.licenseVersion !== undefined &&
    (typeof manifest.licenseVersion !== 'string' || !LICENSE_VERSION_RE.test(manifest.licenseVersion))
  ) {
    errors.push(`licenseVersion "${String(manifest.licenseVersion)}" is not a valid version string`);
  }
  if (
    manifest.licenseSha256 !== undefined &&
    (typeof manifest.licenseSha256 !== 'string' || !HEX64_RE.test(manifest.licenseSha256))
  ) {
    errors.push('licenseSha256 must be a 64-character lowercase hex SHA-256 digest');
  }
  validateLicensingObject(manifest.licensing, errors);
  if (manifest.noticeFiles?.license !== 'LICENSE.txt' || manifest.noticeFiles?.thirdPartyNotices !== 'THIRD-PARTY-NOTICES.txt') {
    errors.push('noticeFiles must declare license="LICENSE.txt" and thirdPartyNotices="THIRD-PARTY-NOTICES.txt"');
  }
  if (typeof manifest.experimental !== 'boolean') {
    errors.push('experimental must be boolean');
  }
  if (manifest.runtimeId === 'zipp-ios' && manifest.experimental !== true) {
    errors.push('zipp-ios must keep experimental=true until separate promotion criteria are met');
  }
  if (!manifest.capabilities || typeof manifest.capabilities !== 'object') {
    errors.push('capabilities must be an object');
  } else {
    if (!Array.isArray(manifest.capabilities.supported)) errors.push('capabilities.supported must be an array');
    if (!Array.isArray(manifest.capabilities.defaultGranted) || manifest.capabilities.defaultGranted.length !== 0) {
      errors.push('capabilities.defaultGranted must be an empty array (default-deny policy)');
    }
  }
  if (!manifest.resourceDefaults || typeof manifest.resourceDefaults !== 'object') {
    errors.push('resourceDefaults must be an object');
  }
  if (typeof manifest.entry !== 'string' || validateNormalizedPackPath(manifest.entry) !== null || !/\.m?js$/.test(manifest.entry)) {
    errors.push(`entry "${String(manifest.entry)}" must be a normalized relative .js/.mjs path`);
  }
  if (!Array.isArray(manifest.files) || manifest.files.length < 3) {
    errors.push('files must list at least adapter, LICENSE.txt, and THIRD-PARTY-NOTICES.txt');
  } else {
    const seen = new Set();
    for (const item of manifest.files) {
      if (!item || typeof item !== 'object') {
        errors.push('files[] item must be an object');
        continue;
      }
      if (item.path === 'runtime-manifest.json' || item.path === 'runtime-manifest.sig') {
        errors.push(`files[] must NOT include self-referential "${item.path}"`);
      }
      const pErr = validateNormalizedPackPath(item.path);
      if (pErr) errors.push(`files[].path: ${pErr}`);
      if (seen.has(item.path)) errors.push(`duplicate files[].path "${item.path}"`);
      seen.add(item.path);
      if (!Number.isInteger(item.bytes) || item.bytes < 0) errors.push(`invalid bytes for "${item.path}"`);
      if (!HEX64_RE.test(String(item.sha256 ?? ''))) errors.push(`invalid sha256 for "${item.path}"`);
    }
    if (!seen.has(manifest.entry)) errors.push(`manifest entry "${manifest.entry}" missing from files[]`);
    if (!seen.has('LICENSE.txt')) errors.push('LICENSE.txt missing from files[]');
    if (!seen.has('THIRD-PARTY-NOTICES.txt')) errors.push('THIRD-PARTY-NOTICES.txt missing from files[]');
  }
  return errors;
}

export function verifyPackBuffer(zipBuffer, options = {}) {
  const errors = [];
  const warnings = [];
  const archiveSha256 = sha256Hex(zipBuffer);
  let unpacked;
  try {
    unpacked = readZipSafe(zipBuffer, options.limits ?? PACK_LIMITS);
  } catch (err) {
    return { ok: false, errors: [err.message], warnings, archiveSha256, manifest: null, manifestSha256: null };
  }

  const { files, totalExpanded } = unpacked;

  // Forbidden paths & secrets scan
  for (const [name, content] of files) {
    for (const pat of FORBIDDEN_PATH_PATTERNS) {
      if (pat.test(name)) {
        errors.push(`Forbidden file inside public pack: "${name}" (matched ${pat})`);
      }
    }
    const ext = path.posix.extname(name).toLowerCase();
    if (TEXT_SCAN_EXT.has(ext) && content.length <= 8 * 1024 * 1024) {
      const text = content.toString('utf8');
      for (const secret of SECRET_PATTERNS) {
        if (secret.re.test(text)) {
          errors.push(`Potential secret (${secret.name}) detected in "${name}"`);
        }
      }
    }
  }

  const manifestBytes = files.get('runtime-manifest.json');
  if (!manifestBytes) {
    errors.push('Archive is missing runtime-manifest.json');
    return { ok: false, errors, warnings, archiveSha256, manifest: null, manifestSha256: null };
  }
  const manifestSha256 = sha256Hex(manifestBytes);

  // Verify signature BEFORE parsing JSON!
  if (options.signatureEnvelope) {
    const sigRes = verifyRawBytes(
      manifestBytes,
      options.signatureEnvelope,
      options.trustedKeys ?? [],
      options.revokedKeyIds ?? []
    );
    if (!sigRes.valid) {
      errors.push(`Detached signature verification failed: ${sigRes.reason}`);
    }
  } else if (options.requireSignature) {
    errors.push('Detached runtime-manifest.sig is required but was not provided');
  }

  if (options.expectedArchiveSha256 && archiveSha256 !== options.expectedArchiveSha256.toLowerCase()) {
    errors.push(`Archive SHA-256 mismatch: expected ${options.expectedArchiveSha256}, got ${archiveSha256}`);
  }
  if (options.expectedManifestSha256 && manifestSha256 !== options.expectedManifestSha256.toLowerCase()) {
    errors.push(`Manifest SHA-256 mismatch: expected ${options.expectedManifestSha256}, got ${manifestSha256}`);
  }

  let manifest;
  try {
    manifest = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(manifestBytes));
  } catch {
    errors.push('runtime-manifest.json is not valid UTF-8 JSON');
    return { ok: false, errors, warnings, archiveSha256, manifest: null, manifestSha256 };
  }

  errors.push(...validateRuntimeManifest(manifest));
  if (options.expectedRuntime && manifest.runtimeId !== options.expectedRuntime) {
    errors.push(`Expected runtimeId "${options.expectedRuntime}", got "${manifest.runtimeId}"`);
  }
  if (options.expectedVersion && manifest.runtimeVersion !== options.expectedVersion) {
    errors.push(`Expected runtimeVersion "${options.expectedVersion}", got "${manifest.runtimeVersion}"`);
  }

  if (Array.isArray(manifest.files)) {
    const listed = new Map();
    for (const item of manifest.files) {
      listed.set(item.path, item);
      const actual = files.get(item.path);
      if (!actual) {
        errors.push(`Manifest lists missing file "${item.path}"`);
        continue;
      }
      if (actual.length !== item.bytes) {
        errors.push(`Byte length mismatch for "${item.path}": manifest=${item.bytes}, actual=${actual.length}`);
      }
      const digest = sha256Hex(actual);
      if (digest !== item.sha256) {
        errors.push(`SHA-256 mismatch for "${item.path}": manifest=${item.sha256}, actual=${digest}`);
      }
      if (item.uncompressedPath && item.uncompressedSha256) {
        const rawEntry = files.get(item.uncompressedPath);
        if (!rawEntry) {
          errors.push(`Compressed file "${item.path}" references missing uncompressedPath "${item.uncompressedPath}"`);
        } else if (sha256Hex(rawEntry) !== item.uncompressedSha256) {
          errors.push(`uncompressedSha256 mismatch for "${item.path}" -> "${item.uncompressedPath}"`);
        }
      }
    }
    for (const name of files.keys()) {
      if (name === 'runtime-manifest.json') continue;
      if (!listed.has(name)) {
        errors.push(`Unexpected unlisted file in archive: "${name}"`);
      }
    }
  }

  // Verify LICENSE.txt references LicenseRef-ZIPP-Runtime-Proprietary and matches manifest licenseSha256
  const licBytes = files.get('LICENSE.txt');
  const actualLicenseSha256 = licBytes ? sha256Hex(licBytes) : null;
  if (licBytes) {
    const licText = licBytes.toString('utf8');
    if (!licText.includes(PROPRIETARY_LICENSE)) {
      warnings.push(`LICENSE.txt does not explicitly mention ${PROPRIETARY_LICENSE}`);
    }
    if (typeof manifest.licenseSha256 === 'string' && HEX64_RE.test(manifest.licenseSha256)) {
      if (manifest.licenseSha256 !== actualLicenseSha256) {
        errors.push(
          `licenseSha256 mismatch: manifest=${manifest.licenseSha256}, LICENSE.txt=${actualLicenseSha256}`
        );
      }
    }
  }
  if (options.requireLicenseDigest) {
    if (!manifest.licenseVersion) {
      errors.push('manifest.licenseVersion is required (--require-license-digest)');
    }
    if (!manifest.licenseSha256) {
      errors.push('manifest.licenseSha256 is required (--require-license-digest)');
    }
  }

  return {
    ok: errors.length === 0,
    errors,
    warnings,
    archiveSha256,
    archiveBytes: zipBuffer.length,
    totalExpandedBytes: totalExpanded,
    fileCount: files.size,
    manifestSha256,
    licenseSha256: actualLicenseSha256,
    manifest,
  };
}

function getOpt(args, flag) {
  const i = args.indexOf(flag);
  return i >= 0 ? args[i + 1] : undefined;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const args = process.argv.slice(2);
  const zipPath = args.find((a) => !a.startsWith('--') && args[args.indexOf(a) - 1]?.startsWith('--') !== true);
  if (!zipPath) {
    console.error('Usage: node scripts/verify-pack.mjs <pack.zip> [--sig <sig>] [--trusted-keys <json>] [--public-key <b64url>] [--sums <SHA256SUMS>] [--require-signature] [--expected-runtime <id>] [--expected-version <ver>] [--json]');
    process.exit(2);
  }
  const zipBuf = fs.readFileSync(zipPath);
  const sigPath = getOpt(args, '--sig');
  const keysPath = getOpt(args, '--trusted-keys');
  const pubB64 = getOpt(args, '--public-key');
  const sumsPath = getOpt(args, '--sums');
  const requireSignature = args.includes('--require-signature');
  const requireLicenseDigest = args.includes('--require-license-digest');
  const asJson = args.includes('--json');

  let signatureEnvelope = null;
  let trustedKeys = [];
  let revokedKeyIds = [];
  if (sigPath) {
    signatureEnvelope = JSON.parse(fs.readFileSync(sigPath, 'utf8'));
    if (pubB64) {
      trustedKeys = [{ keyId: signatureEnvelope.keyId, algorithm: 'Ed25519', status: 'active', publicKeyBase64Url: pubB64 }];
    } else if (keysPath) {
      const k = JSON.parse(fs.readFileSync(keysPath, 'utf8'));
      trustedKeys = [...(k.keys ?? []), ...(k.trustedKeys ?? [])];
      revokedKeyIds = k.revokedKeys ?? [];
    }
  }

  const res = verifyPackBuffer(zipBuf, {
    signatureEnvelope,
    trustedKeys,
    revokedKeyIds,
    requireSignature,
    requireLicenseDigest,
    expectedRuntime: getOpt(args, '--expected-runtime'),
    expectedVersion: getOpt(args, '--expected-version'),
  });

  if (sumsPath) {
    const sumsText = fs.readFileSync(sumsPath, 'utf8');
    const sums = new Map();
    for (const line of sumsText.split(/\r?\n/)) {
      const m = /^([0-9a-f]{64})\s+\*?(.+?)\s*$/i.exec(line.trim());
      if (m) sums.set(m[2], m[1].toLowerCase());
    }
    const base = path.basename(zipPath);
    if (sums.get(base) !== res.archiveSha256) {
      res.ok = false;
      res.errors.push(`SHA256SUMS mismatch for ${base}`);
    }
    if (sums.has('runtime-manifest.json') && sums.get('runtime-manifest.json') !== res.manifestSha256) {
      res.ok = false;
      res.errors.push('SHA256SUMS mismatch for runtime-manifest.json');
    }
  }

  if (asJson) {
    console.log(JSON.stringify({ ...res, manifest: res.manifest ? { runtimeId: res.manifest.runtimeId, runtimeVersion: res.manifest.runtimeVersion, license: res.manifest.license, licenseVersion: res.manifest.licenseVersion ?? null, licenseSha256: res.manifest.licenseSha256 ?? null, experimental: res.manifest.experimental } : null }, null, 2));
  } else if (res.ok) {
    const licVer = res.manifest.licenseVersion ? ` v${res.manifest.licenseVersion}` : '';
    console.log(`PASS: ${path.basename(zipPath)} (${res.manifest.runtimeId} ${res.manifest.runtimeVersion}, ${res.fileCount} files, ${(res.archiveBytes / 1024).toFixed(1)} KB zip, ${(res.totalExpandedBytes / 1024).toFixed(1)} KB expanded, license=${res.manifest.license}${licVer})`);
    for (const w of res.warnings) console.warn(`  WARN: ${w}`);
  } else {
    console.error(`FAIL: ${path.basename(zipPath)}`);
    for (const e of res.errors) console.error(`  - ${e}`);
  }
  process.exit(res.ok ? 0 : 1);
}
