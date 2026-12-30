import type {
  ArchivalSuiteId,
  KemSuiteId,
  NistSecurityLevel,
  SignatureSuiteId,
} from '../constants.js';
import { PqcPolicyViolationError } from '../errors.js';

export interface CryptoPolicy {
  /** Minimum permitted NIST Post-Quantum Security Level (default: `3`) */
  readonly minSecurityLevel: NistSecurityLevel;
  /** Require classical + post-quantum hybrid mode (default: `true`) */
  readonly requireHybrid: boolean;
  /** Optional explicit allowlist of permitted Hybrid KEM suites */
  readonly allowedKemSuites?: readonly KemSuiteId[];
  /** Optional explicit allowlist of permitted Hybrid Signature suites */
  readonly allowedSignatureSuites?: readonly SignatureSuiteId[];
  /** Optional explicit allowlist of permitted Archival Signature suites */
  readonly allowedArchivalSuites?: readonly ArchivalSuiteId[];
  /** Optional allowlist of active 16-char hex Key IDs (`kid`) */
  readonly allowedKeyIds?: readonly string[];
  /** Optional denylist of compromised or retired 16-char hex Key IDs (`kid`) */
  readonly revokedKeyIds?: readonly string[];
}

export const DEFAULT_CRYPTO_POLICY: CryptoPolicy = Object.freeze({
  minSecurityLevel: 3,
  requireHybrid: true,
});

export const CNSA_2_0_CRYPTO_POLICY: CryptoPolicy = Object.freeze({
  minSecurityLevel: 5,
  requireHybrid: true,
  allowedKemSuites: Object.freeze(['ml-kem-1024-p384'] as const),
  allowedSignatureSuites: Object.freeze(['ed25519-ml-dsa-87'] as const),
});

let globalActivePolicy: CryptoPolicy | null = null;

/**
 * Normalizes a partial policy configuration against `DEFAULT_CRYPTO_POLICY` (`minSecurityLevel: 3`, `requireHybrid: true`).
 */
export function createCryptoPolicy(overrides: Partial<CryptoPolicy> = {}): CryptoPolicy {
  if (overrides.minSecurityLevel !== undefined && ![1, 2, 3, 5].includes(overrides.minSecurityLevel)) {
    throw new PqcPolicyViolationError('Invalid minimum security level');
  }
  return Object.freeze({
    minSecurityLevel: overrides.minSecurityLevel ?? DEFAULT_CRYPTO_POLICY.minSecurityLevel,
    requireHybrid: overrides.requireHybrid ?? DEFAULT_CRYPTO_POLICY.requireHybrid,
    ...(overrides.allowedKemSuites !== undefined
      ? { allowedKemSuites: Object.freeze([...overrides.allowedKemSuites]) }
      : {}),
    ...(overrides.allowedSignatureSuites !== undefined
      ? { allowedSignatureSuites: Object.freeze([...overrides.allowedSignatureSuites]) }
      : {}),
    ...(overrides.allowedArchivalSuites !== undefined
      ? { allowedArchivalSuites: Object.freeze([...overrides.allowedArchivalSuites]) }
      : {}),
    ...(overrides.allowedKeyIds !== undefined
      ? {
          allowedKeyIds: Object.freeze(
            overrides.allowedKeyIds.map((k) => k.trim().toLowerCase())
          ),
        }
      : {}),
    ...(overrides.revokedKeyIds !== undefined
      ? {
          revokedKeyIds: Object.freeze(
            overrides.revokedKeyIds.map((k) => k.trim().toLowerCase())
          ),
        }
      : {}),
  });
}

/**
 * Sets or clears an optional process-wide default `CryptoPolicy` applied to all decrypt/verify calls.
 */
export function setGlobalCryptoPolicy(policy: Partial<CryptoPolicy> | null): CryptoPolicy | null {
  globalActivePolicy = policy === null ? null : createCryptoPolicy(policy);
  return globalActivePolicy;
}

export function getGlobalCryptoPolicy(): CryptoPolicy | null {
  return globalActivePolicy;
}

export function resolveEffectivePolicy(
  callSitePolicy?: Partial<CryptoPolicy>
): CryptoPolicy | null {
  if (callSitePolicy === undefined) return globalActivePolicy;
  const base = globalActivePolicy;
  const local = createCryptoPolicy({...base,...callSitePolicy});
  if (!base) return local;

  // A request may restrict a process policy, never discard its requirements.
  function intersect<T>(a?: readonly T[], b?: readonly T[]): readonly T[] | undefined {
    return a && b ? a.filter(item => b.includes(item)) : a ?? b;
  }
  return createCryptoPolicy({
    minSecurityLevel: Math.max(base.minSecurityLevel, local.minSecurityLevel) as NistSecurityLevel,
    requireHybrid: base.requireHybrid || local.requireHybrid,
    allowedKemSuites: intersect(base.allowedKemSuites, local.allowedKemSuites),
    allowedSignatureSuites: intersect(base.allowedSignatureSuites, local.allowedSignatureSuites),
    allowedArchivalSuites: intersect(base.allowedArchivalSuites, local.allowedArchivalSuites),
    allowedKeyIds: intersect(base.allowedKeyIds, local.allowedKeyIds),
    revokedKeyIds: [...new Set([...(base.revokedKeyIds ?? []), ...(local.revokedKeyIds ?? [])])],
  });
}

/**
 * Enforces Key ID (`kid`) revocation denylist and active allowlist BEFORE running expensive lattice math.
 */
export function enforceKeyIdPolicy(kidHex: string, policy: CryptoPolicy): void {
  const normalizedKid = kidHex.trim().toLowerCase();

  if (policy.revokedKeyIds && policy.revokedKeyIds.includes(normalizedKid)) {
    throw new PqcPolicyViolationError(`Key ID "${normalizedKid}" is revoked`);
  }

  if (policy.allowedKeyIds && !policy.allowedKeyIds.includes(normalizedKid)) {
    throw new PqcPolicyViolationError(
      `Key ID "${normalizedKid}" is not in policy.allowedKeyIds`
    );
  }
}

export function enforceKemSuitePolicy(
  params: {
    suite: KemSuiteId;
    nistLevel: NistSecurityLevel;
    isHybrid: boolean;
    kidHex?: string;
  },
  policyInput?: Partial<CryptoPolicy>
): void {
  const policy = resolveEffectivePolicy(policyInput);
  if (!policy) {
    return;
  }

  if (params.kidHex !== undefined) {
    enforceKeyIdPolicy(params.kidHex, policy);
  }

  if (policy.requireHybrid && !params.isHybrid) {
    throw new PqcPolicyViolationError(
      `Suite "${params.suite}" is non-hybrid, violating requireHybrid=true`
    );
  }

  if (params.nistLevel < policy.minSecurityLevel) {
    throw new PqcPolicyViolationError(
      `KEM suite "${params.suite}" (NIST Level ${params.nistLevel}) is below policy minSecurityLevel (${policy.minSecurityLevel})`
    );
  }

  if (policy.allowedKemSuites && !policy.allowedKemSuites.includes(params.suite)) {
    throw new PqcPolicyViolationError(
      `KEM suite "${params.suite}" is not permitted by policy.allowedKemSuites`
    );
  }
}

export function enforceSignatureSuitePolicy(
  params: {
    suite: SignatureSuiteId;
    nistLevel: NistSecurityLevel;
    isHybrid: boolean;
    kidHex?: string;
  },
  policyInput?: Partial<CryptoPolicy>
): void {
  const policy = resolveEffectivePolicy(policyInput);
  if (!policy) {
    return;
  }

  if (params.kidHex !== undefined) {
    enforceKeyIdPolicy(params.kidHex, policy);
  }

  if (policy.requireHybrid && !params.isHybrid) {
    throw new PqcPolicyViolationError(
      `Signature suite "${params.suite}" is non-hybrid, violating requireHybrid=true`
    );
  }

  if (params.nistLevel < policy.minSecurityLevel) {
    throw new PqcPolicyViolationError(
      `Signature suite "${params.suite}" (NIST Level ${params.nistLevel}) is below policy minSecurityLevel (${policy.minSecurityLevel})`
    );
  }

  if (
    policy.allowedSignatureSuites &&
    !policy.allowedSignatureSuites.includes(params.suite)
  ) {
    throw new PqcPolicyViolationError(
      `Signature suite "${params.suite}" is not permitted by policy.allowedSignatureSuites`
    );
  }
}

export function enforceArchivalSuitePolicy(
  params: {
    suite: ArchivalSuiteId;
    nistLevel: NistSecurityLevel;
    isHybrid: boolean;
    kidHex?: string;
  },
  policyInput?: Partial<CryptoPolicy>
): void {
  const policy = resolveEffectivePolicy(policyInput);
  if (!policy) {
    return;
  }

  if (params.kidHex !== undefined) {
    enforceKeyIdPolicy(params.kidHex, policy);
  }

  if (policy.requireHybrid && !params.isHybrid) {
    throw new PqcPolicyViolationError(
      `Archival suite "${params.suite}" is non-hybrid, violating requireHybrid=true`
    );
  }

  if (params.nistLevel < policy.minSecurityLevel) {
    throw new PqcPolicyViolationError(
      `Archival suite "${params.suite}" (NIST Level ${params.nistLevel}) is below policy minSecurityLevel (${policy.minSecurityLevel})`
    );
  }

  if (policy.allowedArchivalSuites && !policy.allowedArchivalSuites.includes(params.suite)) {
    throw new PqcPolicyViolationError(
      `Archival suite "${params.suite}" is not permitted by policy.allowedArchivalSuites`
    );
  }
}
