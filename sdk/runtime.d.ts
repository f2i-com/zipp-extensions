/**
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 f2i.com
 *
 * Public TypeScript contract for ZIPP Runtime Extensions (Adapter API v1).
 *
 * This declaration file is Apache-2.0 licensed. The compiled WebAssembly
 * runtime binaries loaded through this contract are proprietary to f2i.com and
 * governed by LicenseRef-ZIPP-Runtime-Proprietary (see LICENSE-RUNTIMES.txt).
 */

export type ExtensionRuntimeId =
  | 'zipp-dotnet'
  | 'zipp-flash'
  | 'zipp-android'
  | 'zipp-ios'
  | 'zipp-bi'
  | 'zipp-office';

export type ExtensionLicenseIdentifier = 'LicenseRef-ZIPP-Runtime-Proprietary';

export type ExtensionInputFormat =
  | 'pe-managed'
  | 'vb6'
  | 'swf'
  | 'zbc'
  | 'apk'
  | 'dex'
  | 'jar'
  | 'ipa'
  | 'macho-arm64'
  | 'pbip-zip'
  | 'bi-native'
  | 'pbix'
  | 'pbit'
  | 'vba-source'
  | 'vba-project'
  | 'vba-project-bin'
  | 'access-bundle'
  | 'mdb'
  | 'accdb'
  | 'xlsx'
  | 'xlsm'
  | 'xlsb'
  | 'xls';

export type PermittedDevelopmentHost = 'softn' | 'oaiy';

export type EntitlementUsageClass =
  | 'personal-noncommercial'
  | 'educational'
  | 'commercial-evaluation'
  | 'commercial-dev'
  | 'formlogic-hosted'
  | 'commercial-self-hosted'
  | 'enterprise'
  | 'oem';

export type EntitlementAudience =
  | 'softn'
  | 'formlogic'
  | 'oaiy'
  | 'self-hosted'
  | 'oem';

export interface ExtensionLicensingMetadata {
  licensor?: string;
  nonCommercialDevelopment: boolean;
  commercialEvaluationPermitted?: boolean;
  commercialEvaluationDays?: number;
  publicHostingRequiresLicense?: boolean;
  permittedDevelopmentHosts: PermittedDevelopmentHost[];
  commercialLicenseRequired: boolean;
  commercialLicensingUrl: string;
  licenseUrl?: string;
  redistributionRequiresPermission: boolean;
  sourceAvailable: false;
  userCodeUnencumbered?: boolean;
}

export interface LicenseAcceptanceRecord {
  schemaVersion: 1;
  runtimeId: ExtensionRuntimeId;
  runtimeVersion: string;
  hostKind: 'softn' | 'oaiy' | 'formlogic' | 'self-hosted' | 'oem';
  license: ExtensionLicenseIdentifier;
  licenseVersion: string;
  licenseSha256: string | null;
  acceptedAt: string;
  usageMode:
    | 'personal-noncommercial'
    | 'educational'
    | 'commercial-evaluation'
    | 'commercial-dev'
    | 'commercial-production';
  commercialRequested?: boolean;
}

export interface DetachedEd25519Signature {
  formatVersion: 1;
  algorithm: 'Ed25519';
  keyId: string;
  encoding: 'base64url-nopad';
  payloadSha256: string;
  signedAt: string;
  signature: string;
}

export interface TrustedPublicKey {
  keyId: string;
  algorithm: 'Ed25519';
  publicKeyBase64Url: string | null;
  status: 'active' | 'pending-owner-provisioning' | 'revoked';
  purpose?: 'release-signing' | 'commercial-entitlement';
  validFrom?: string;
  validUntil?: string | null;
}

export interface RuntimeManifestFile {
  path: string;
  bytes: number;
  sha256: string;
  role?:
    | 'adapter'
    | 'host'
    | 'worker'
    | 'renderer'
    | 'storage'
    | 'wasm-glue'
    | 'wasm'
    | 'wasm-br'
    | 'wasm-gz'
    | 'style'
    | 'types'
    | 'metadata'
    | 'license'
    | 'notices'
    | 'asset';
  contentEncoding?: 'br' | 'gzip' | null;
  uncompressedPath?: string | null;
  uncompressedSha256?: string | null;
  optionalModule?: string | null;
}

export interface RuntimeManifest {
  manifestSchemaVersion: 1;
  runtimeId: ExtensionRuntimeId;
  displayName: string;
  summary?: string;
  runtimeVersion: string;
  adapterApiVersion: number;
  rendererProtocolVersion?: number | null;
  sourceCommit: string;
  generatedAt: string;
  internalEngines: Record<string, string | null>;
  supportedInputKinds: string[];
  supportedSubsetSummary?: string;
  unsupportedFeatures?: string[];
  requiredHostApis: string[];
  license: ExtensionLicenseIdentifier;
  licenseVersion?: string;
  licenseSha256?: string;
  licensing: ExtensionLicensingMetadata;
  noticeFiles: {
    license: 'LICENSE.txt';
    thirdPartyNotices: 'THIRD-PARTY-NOTICES.txt';
  };
  experimental: boolean;
  experimentalNotice?: string | null;
  executionModel?: 'dedicated-worker' | 'worker-with-canvas-host' | 'hybrid-worker-pending';
  capabilities: {
    supported: string[];
    defaultGranted: readonly [];
    stateSnapshot?: boolean;
    semanticUiTree?: boolean;
    audioOutput?: boolean;
    canvasRendering?: boolean;
    workerOffscreenCanvas?: boolean;
  };
  resourceDefaults: {
    maxStepsPerDispatch?: number;
    dispatchTimeoutMs?: number;
    maxMemoryBytes?: number;
    maxGuestPackageBytes?: number;
    maxStorageBytes?: number;
    maxConcurrentSessions?: number;
  };
  entry: string;
  workerEntry?: string | null;
  optionalModules?: Record<
    string,
    {
      description: string;
      lazy: boolean;
      files: string[];
    }
  >;
  sizes?: Record<string, number>;
  sourceBundleManifest?: string | null;
  files: RuntimeManifestFile[];
}

export interface RegistryReleaseRecord {
  version: string;
  adapterApiVersion: number;
  tag: string;
  archiveFile: string;
  archiveBytes: number;
  archiveSha256: string;
  manifestSha256: string;
  sumsSha256: string;
  signatureKeyId?: string;
  publishedAt: string;
  sourceCommit?: string;
  wasmRawBytes?: number;
  wasmBrotliBytes?: number;
  formats: string[];
  optionalModules?: string[];
  compatibilityRange?: string;
  license: ExtensionLicenseIdentifier;
  licenseVersion?: string;
  licenseSha256?: string;
  licensing: ExtensionLicensingMetadata;
  experimental: boolean;
}

export interface ExtensionRegistry {
  schemaVersion: 1;
  sequence: number;
  updatedAt: string;
  repository: string;
  license: ExtensionLicenseIdentifier;
  licenseVersion?: string;
  licenseSha256?: string;
  licensing: ExtensionLicensingMetadata;
  revokedReleases?: Array<{
    runtimeId: ExtensionRuntimeId;
    version: string;
    tag?: string;
    manifestSha256?: string;
    reason: string;
    revokedAt: string;
  }>;
  runtimes: Partial<
    Record<
      ExtensionRuntimeId,
      RegistryReleaseRecord & {
        releases?: Record<string, RegistryReleaseRecord>;
      }
    >
  >;
}

export interface ApplicationRuntimeDeclaration {
  id: ExtensionRuntimeId;
  adapterApiVersion: 1;
  entry: string;
  runtimeVersion?: string;
  format?: ExtensionInputFormat;
  optionalModules?: string[];
  args?: string[];
  display?: {
    width?: number;
    height?: number;
    scale?: number;
    darkMode?: boolean;
    fitViewport?: boolean;
  };
  experimentalAcknowledged?: boolean;
}

export type RuntimeErrorCode =
  | 'unsupported-format'
  | 'version-mismatch'
  | 'integrity'
  | 'permission'
  | 'entitlement'
  | 'budget'
  | 'timeout'
  | 'crash'
  | 'lifecycle'
  | 'not-installed'
  | 'experimental-required';

export type AuditStatus = 'supported' | 'partial' | 'blocked' | 'unsupported';

export interface AuditFinding {
  code: string;
  severity: 'info' | 'warn' | 'error';
  message: string;
}

export interface AuditReport {
  runtimeId: ExtensionRuntimeId;
  status: AuditStatus;
  format: string;
  summary: string;
  entry: string;
  findings: AuditFinding[];
  unsupportedApis?: string[];
  nativeLibraries?: string[];
  requestedCapabilities?: string[];
  experimental?: boolean;
  raw?: unknown;
}

export interface GuestPackage {
  entry: string;
  name: string;
  bytes: Uint8Array;
  format?: ExtensionInputFormat;
  files?: ReadonlyMap<string, Uint8Array>;
  optionalModules?: string[];
  args?: string[];
  display?: ApplicationRuntimeDeclaration['display'];
  requestedCapabilities?: string[];
}

export interface RuntimeResourceLimits {
  maxStepsPerDispatch: number;
  dispatchTimeoutMs: number;
  maxMemoryBytes: number;
  maxGuestPackageBytes: number;
  maxStorageBytes: number;
}

export interface RuntimeLogger {
  info(message: string, detail?: unknown): void;
  warn(message: string, detail?: unknown): void;
  error(message: string, detail?: unknown): void;
}

export interface RuntimeStorageScope {
  namespace: string;
  tenantId?: string;
  userId?: string;
  appId: string;
  persist: boolean;
  maxBytes: number;
}

export interface RuntimeContext {
  target: HTMLElement;
  baseUrl: string;
  sessionId: string;
  appId: string;
  hostKind: 'softn' | 'oaiy' | 'formlogic' | 'self-hosted' | 'oem';
  effectiveCapabilities: readonly string[];
  networkAllowlist: readonly string[];
  limits: RuntimeResourceLimits;
  storage: RuntimeStorageScope;
  signal: AbortSignal;
  logger: RuntimeLogger;
  allowExperimental?: boolean;
  display?: ApplicationRuntimeDeclaration['display'];
}

export interface RuntimeInput {
  type: string;
  [key: string]: unknown;
}

export interface RuntimeEvent {
  type: 'state' | 'status' | 'audit' | 'frame' | 'log' | 'storage' | 'error' | 'exited' | 'notice';
  timestamp: number;
  detail?: unknown;
}

export interface StateSnapshot {
  format: string;
  version: number;
  runtimeId: ExtensionRuntimeId;
  runtimeVersion?: string;
  createdAt: string;
  data: unknown;
}

export interface RuntimeAdapter {
  readonly id: ExtensionRuntimeId;
  readonly apiVersion: 1;
  readonly experimental?: boolean;
  mount(ctx: RuntimeContext): Promise<void>;
  audit(pkg: GuestPackage): Promise<AuditReport>;
  load(pkg: GuestPackage): Promise<void>;
  start(): Promise<void>;
  dispatch(event: RuntimeInput): Promise<void>;
  subscribe(fn: (event: RuntimeEvent) => void): () => void;
  stop(): Promise<void>;
  dispose(): Promise<void>;
  exportState?(): Promise<StateSnapshot | null>;
  importState?(state: StateSnapshot): Promise<void>;
}

export interface RuntimeAdapterModule {
  createRuntimeAdapter(options?: Record<string, unknown>): RuntimeAdapter;
  ADAPTER_API_VERSION?: number;
  RUNTIME_ID?: ExtensionRuntimeId;
}

export interface EntitlementTokenEnvelope {
  tokenVersion: 1;
  algorithm: 'Ed25519';
  keyId: string;
  payloadBase64Url: string;
  signature: string;
}

export interface EntitlementClaims {
  tokenVersion: 1;
  iss: string;
  aud: EntitlementAudience;
  licenseId: string;
  customerId: string;
  licenseeName?: string;
  licenseIdentifier: ExtensionLicenseIdentifier;
  usageClass: EntitlementUsageClass;
  allowedRuntimes: ExtensionRuntimeId[];
  allowedModules?: string[];
  allowedDomains?: string[];
  nbf?: number;
  iat: number;
  exp: number;
  offlineGraceSeconds?: number;
}

export interface EntitlementCheckOptions {
  runtimeId: ExtensionRuntimeId;
  hostKind: 'softn' | 'oaiy' | 'formlogic' | 'self-hosted' | 'oem';
  usageMode:
    | 'personal-noncommercial'
    | 'educational'
    | 'commercial-evaluation'
    | 'commercial-dev'
    | 'commercial-production';
  hostname?: string;
  optionalModules?: string[];
  token?: EntitlementTokenEnvelope | string | null;
  trustedKeys?: readonly TrustedPublicKey[];
  revokedKeyIds?: readonly string[];
  nowUnixSeconds?: number;
  offline?: boolean;
  licensing?: ExtensionLicensingMetadata;
}

export interface EntitlementCheckResult {
  allowed: boolean;
  mode: 'free-noncommercial' | 'commercial-evaluation' | 'commercial-entitled' | 'denied';
  license: ExtensionLicenseIdentifier;
  reason: string;
  notice: string;
  claims?: EntitlementClaims;
  inOfflineGrace?: boolean;
}

export const ALLOWLISTED_RUNTIME_IDS: readonly ExtensionRuntimeId[];
export const PROPRIETARY_LICENSE_ID: ExtensionLicenseIdentifier;
export const PROPRIETARY_LICENSE_VERSION: string;
export const DEFAULT_COMMERCIAL_EVALUATION_DAYS: number;
export const DEFAULT_LICENSE_URL: string;
export const DEFAULT_LICENSING_METADATA: Readonly<ExtensionLicensingMetadata>;

export function isAllowlistedRuntimeId(id: unknown): id is ExtensionRuntimeId;
export function normalizeHostname(host: string): string;
export function hostnameMatchesRule(hostname: string, rule: string): boolean;
export function formatLicensingNotice(
  runtimeId: ExtensionRuntimeId,
  licensing?: Partial<ExtensionLicensingMetadata>,
  experimental?: boolean
): string;
export function createLicenseAcceptanceRecord(options: {
  runtimeId: ExtensionRuntimeId;
  runtimeVersion?: string;
  hostKind?: LicenseAcceptanceRecord['hostKind'];
  licenseVersion?: string;
  licenseSha256?: string | null;
  acceptedAt?: string;
  usageMode?: LicenseAcceptanceRecord['usageMode'];
  commercialRequested?: boolean;
}): LicenseAcceptanceRecord;
export function isLicenseAcceptanceValid(
  record: unknown,
  expected: {
    runtimeId: ExtensionRuntimeId;
    licenseVersion?: string;
    licenseSha256?: string | null;
  }
): record is LicenseAcceptanceRecord;
export function verifyDetachedSignature(
  payloadBytes: Uint8Array,
  signatureEnvelope: DetachedEd25519Signature,
  trustedKeys: readonly TrustedPublicKey[],
  revokedKeyIds?: readonly string[]
): Promise<{ valid: boolean; reason: string; keyId?: string }>;
export function verifyEntitlementToken(
  token: EntitlementTokenEnvelope | string,
  trustedKeys: readonly TrustedPublicKey[],
  options: {
    runtimeId: ExtensionRuntimeId;
    audience?: EntitlementAudience;
    hostname?: string;
    optionalModules?: string[];
    revokedKeyIds?: readonly string[];
    nowUnixSeconds?: number;
    offline?: boolean;
  }
): Promise<{ valid: boolean; reason: string; claims?: EntitlementClaims; inOfflineGrace?: boolean }>;
export function evaluateRuntimeEntitlement(
  options: EntitlementCheckOptions
): Promise<EntitlementCheckResult>;
export function loadSameOriginAdapter(
  packBaseUrl: string,
  manifest: RuntimeManifest
): Promise<RuntimeAdapter>;
