#!/usr/bin/env node
/**
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 f2i.com
 *
 * Atomically updates a single runtime entry in registry.json from a verified
 * release artifact directory (runtime-manifest.json, pack .zip, SHA256SUMS),
 * bumps `sequence` monotonically, preserves immutable historical releases,
 * and refuses to overwrite an already-published version with different bytes.
 *
 * Usage:
 *   node scripts/update-registry.mjs --registry registry.json --manifest runtime-manifest.json --archive zipp-dotnet-0.0.1.zip --sums SHA256SUMS --tag dotnet-v0.0.1 [--key-id <id>] [--sig-out registry.sig --private-key-env ZIPP_EXT_SIGNING_PRIVATE_KEY]
 */

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { sha256Hex, signRawBytes } from './sign-artifact.mjs';
import { verifyPackBuffer } from './verify-pack.mjs';
import { verifyRegistryBytes } from './verify-registry.mjs';

// Keep catalogue terms independent of the individual release being added.
export function catalogueLicense(bytes = fs.readFileSync(new URL('../LICENSE-RUNTIMES.txt', import.meta.url))) {
  const licenseVersion = /^Version:[ \t]*(\d+(?:\.\d+)+)[ \t]*\r?$/m.exec(bytes.toString('utf8'))?.[1];
  if (!licenseVersion) throw new Error('Missing version in LICENSE-RUNTIMES.txt');
  return { licenseVersion, licenseSha256: sha256Hex(bytes) };
}

function getOpt(args, flag) {
  const i = args.indexOf(flag);
  return i >= 0 ? args[i + 1] : undefined;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const args = process.argv.slice(2);
  const regPath = getOpt(args, '--registry') || 'registry.json';
  const manifestPath = getOpt(args, '--manifest');
  const archivePath = getOpt(args, '--archive');
  const sumsPath = getOpt(args, '--sums');
  const tag = getOpt(args, '--tag');
  const keyId = getOpt(args, '--key-id');
  const sigOut = getOpt(args, '--sig-out');
  const privEnv = getOpt(args, '--private-key-env');
  const privFile = getOpt(args, '--private-key-file');

  if (!manifestPath || !archivePath || !sumsPath || !tag) {
    console.error('Missing required arguments: --manifest --archive --sums --tag');
    process.exit(2);
  }

  const archiveBuf = fs.readFileSync(archivePath);
  const manifestBuf = fs.readFileSync(manifestPath);
  const sumsBuf = fs.readFileSync(sumsPath);
  const packCheck = verifyPackBuffer(archiveBuf, {
    expectedManifestSha256: sha256Hex(manifestBuf),
  });
  if (!packCheck.ok) {
    console.error('Refusing registry update — pack verification failed:');
    for (const e of packCheck.errors) console.error(`  - ${e}`);
    process.exit(1);
  }

  const manifest = packCheck.manifest;
  const reg = JSON.parse(fs.readFileSync(regPath, 'utf8'));
  const prevEntry = reg.runtimes?.[manifest.runtimeId];
  const existingReleases = prevEntry?.releases ? { ...prevEntry.releases } : {};
  if (prevEntry && prevEntry.version && !existingReleases[prevEntry.version]) {
    const { releases: _ignored, ...prevFlat } = prevEntry;
    existingReleases[prevEntry.version] = prevFlat;
  }

  const record = {
    version: manifest.runtimeVersion,
    adapterApiVersion: manifest.adapterApiVersion,
    tag,
    archiveFile: path.basename(archivePath),
    archiveBytes: archiveBuf.length,
    archiveSha256: packCheck.archiveSha256,
    manifestSha256: packCheck.manifestSha256,
    sumsSha256: sha256Hex(sumsBuf),
    ...(keyId ? { signatureKeyId: keyId } : {}),
    publishedAt: manifest.generatedAt,
    sourceCommit: manifest.sourceCommit,
    ...(typeof manifest.sizes?.wasmRawBytes === 'number' ? { wasmRawBytes: manifest.sizes.wasmRawBytes } : {}),
    ...(typeof manifest.sizes?.wasmBrotliBytes === 'number' ? { wasmBrotliBytes: manifest.sizes.wasmBrotliBytes } : {}),
    formats: [...manifest.supportedInputKinds],
    ...(manifest.optionalModules && Object.keys(manifest.optionalModules).length > 0
      ? { optionalModules: Object.keys(manifest.optionalModules).sort() }
      : {}),
    license: manifest.license,
    ...(typeof manifest.licenseVersion === 'string' ? { licenseVersion: manifest.licenseVersion } : {}),
    ...(typeof manifest.licenseSha256 === 'string' ? { licenseSha256: manifest.licenseSha256 } : {}),
    licensing: manifest.licensing,
    experimental: manifest.experimental,
  };

  // Immutability check: never replace an already published version with different bytes!
  const priorSame = existingReleases[record.version];
  if (priorSame) {
    if (priorSame.archiveSha256 !== record.archiveSha256 || priorSame.manifestSha256 !== record.manifestSha256) {
      console.error(`FAIL: ${manifest.runtimeId} ${record.version} already exists in registry with different digests. Issue a new version instead of mutating published bytes.`);
      process.exit(1);
    }
    console.log(`Idempotent: ${manifest.runtimeId} ${record.version} already recorded with identical digests.`);
    process.exit(0);
  }

  existingReleases[record.version] = record;
  const nextReg = {
    ...reg,
    ...catalogueLicense(),
    sequence: (Number(reg.sequence) || 0) + 1,
    updatedAt: new Date().toISOString().replace(/\.\d{3}Z$/, 'Z'),
    runtimes: {
      ...(reg.runtimes || {}),
      [manifest.runtimeId]: {
        ...record,
        releases: existingReleases,
      },
    },
  };

  const outBytes = Buffer.from(`${JSON.stringify(nextReg, null, 2)}\n`, 'utf8');
  const check = verifyRegistryBytes(outBytes, { minSequence: Number(reg.sequence) || 1 });
  if (!check.ok) {
    console.error('Generated registry.json failed validation:');
    for (const e of check.errors) console.error(`  - ${e}`);
    process.exit(1);
  }

  fs.writeFileSync(regPath, outBytes);
  console.log(`Updated ${regPath}: ${manifest.runtimeId}@${record.version} (sequence=${nextReg.sequence})`);

  if (sigOut && (privEnv || privFile)) {
    const pem = privFile ? fs.readFileSync(privFile, 'utf8') : process.env[privEnv];
    if (!pem || !keyId) {
      console.error('Signing requires --key-id and valid private key');
      process.exit(1);
    }
    const normalizedPem = pem.includes('\\n') && !pem.includes('\n') ? pem.replace(/\\n/g, '\n') : pem;
    const envelope = signRawBytes(outBytes, normalizedPem, keyId);
    fs.writeFileSync(sigOut, `${JSON.stringify(envelope, null, 2)}\n`, 'utf8');
    console.log(`Signed ${regPath} -> ${sigOut} (keyId=${keyId})`);
  }
}
