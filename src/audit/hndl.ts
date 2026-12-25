import type { AuditSeverity } from './rules.js';

export type CryptographicRole =
  | 'IMMEDIATE_CLASSICAL_VULNERABILITY'
  | 'CONFIDENTIALITY_AT_REST_OR_TRANSIT'
  | 'LONG_LIVED_SIGNATURE'
  | 'EPHEMERAL_AUTH_SIGNATURE'
  | 'QUANTUM_SAFE_COMPLIANT';

export type HndlExposureLevel =
  | 'immediate_classical_blocker'
  | 'critical_hndl_harvestable_today'
  | 'high_horizon_forgery_risk'
  | 'medium_2030_deprecation_target'
  | 'none_quantum_safe';

export type MigrationPriority = 1 | 2 | 3;

export interface HndlClassification {
  readonly cryptoRole: CryptographicRole;
  readonly hndlExposure: HndlExposureLevel;
  readonly migrationPriority: MigrationPriority | null;
  readonly estimatedWireSizeDeltaBytes: number;
  readonly rationale: string;
}

export interface MoscaParameters {
  /** X: Number of years confidential data or long-lived signatures must remain secure (default: 10) */
  dataShelfLifeYearsX?: number;
  /** Y: Engineering & rollout years required to complete cryptographic migration (default: 2) */
  migrationTimeYearsY?: number;
  /** Z: Planning horizon in years until a Cryptographically Relevant Quantum Computer (default: 8, aligned with ~2034 conservative horizon) */
  crqcHorizonYearsZ?: number;
}

export interface MoscaTheoremEvaluation {
  readonly dataShelfLifeYearsX: number;
  readonly migrationTimeYearsY: number;
  readonly crqcHorizonYearsZ: number;
  /** True when X + Y > Z: adversaries harvesting ciphertext today can decrypt before shelf-life expires */
  readonly hndlWindowBreached: boolean;
  readonly marginYears: number;
  readonly summary: string;
}

export interface PrioritizedMigrationItem {
  readonly priority: MigrationPriority;
  readonly ruleId: string;
  readonly title: string;
  readonly cryptoRole: CryptographicRole;
  readonly hndlExposure: HndlExposureLevel;
  readonly occurrences: number;
  readonly locations: readonly string[];
  readonly estimatedWireSizeDeltaBytes: number;
  readonly replacementSnippet: string;
  readonly rationale: string;
}

export interface HndlMigrationReport {
  readonly mosca: MoscaTheoremEvaluation;
  readonly countsByRole: {
    readonly immediateClassicalBlockers: number;
    readonly confidentialityHndlAtRisk: number;
    readonly longLivedSignaturesAtRisk: number;
    readonly ephemeralAuth2030Targets: number;
    readonly quantumSafeAssets: number;
  };
  readonly prioritizedPlan: readonly PrioritizedMigrationItem[];
}

const LONG_LIVED_SIG_KEYWORDS =
  /\b(?:license|pqlic|warranty|archival|deed|contract|firmware|ota|manifest|root_ca|certificate|diploma)\b/i;

const CONFIDENTIALITY_KEYWORDS =
  /\b(?:oaep|ecdh|dh\b|x25519|box\b|encrypt|cipher|kem|kyber|kex|vault)\b/i;

/**
 * Classifies a detected cryptographic finding by its Mosca HNDL role, urgency priority,
 * and wire-size impact in bytes when migrating to `pqc-for-vibe`.
 */
export function classifyFindingHndlRole(params: {
  ruleId: string;
  severity: AuditSeverity;
  primitive: string;
  matchedSnippet: string;
  file: string;
}): HndlClassification {
  if (params.severity === 'safe') {
    return {
      cryptoRole: 'QUANTUM_SAFE_COMPLIANT',
      hndlExposure: 'none_quantum_safe',
      migrationPriority: null,
      estimatedWireSizeDeltaBytes: 0,
      rationale: 'Standardized NIST FIPS 203/204/205 hybrid or 256-bit quantum-resistant symmetric primitive.',
    };
  }

  if (params.severity === 'critical') {
    return {
      cryptoRole: 'IMMEDIATE_CLASSICAL_VULNERABILITY',
      hndlExposure: 'immediate_classical_blocker',
      migrationPriority: 1,
      estimatedWireSizeDeltaBytes: 0,
      rationale:
        'Exploitable today on classical hardware without any quantum computer (secret leak, broken cipher mode, or signature bypass).',
    };
  }

  const combinedContext = `${params.file} ${params.matchedSnippet}`;

  // Confidentiality / key-exchange primitives are immediately exposed to Harvest-Now, Decrypt-Later (HNDL)!
  if (
    params.primitive === 'kem' ||
    params.primitive === 'key-agree' ||
    (params.primitive === 'pke' &&
      (CONFIDENTIALITY_KEYWORDS.test(combinedContext) ||
        !/\b(?:sign|verify|jwt|ecdsa|eddsa)\b/i.test(combinedContext)))
  ) {
    return {
      cryptoRole: 'CONFIDENTIALITY_AT_REST_OR_TRANSIT',
      hndlExposure: 'critical_hndl_harvestable_today',
      migrationPriority: 1,
      estimatedWireSizeDeltaBytes: 1237, // PQV1 X-Wing envelope overhead (53B header + 1120B KEM + 48B DEK + 16B tag)
      rationale:
        'Confidentiality / key-exchange asset exposed to Harvest-Now, Decrypt-Later (HNDL): adversaries recording ciphertext today can decrypt retroactively once CRQCs arrive.',
    };
  }

  // Long-lived signatures (licenses, firmware, root certs, legal contracts) remain verifiable across the CRQC horizon
  if (LONG_LIVED_SIG_KEYWORDS.test(combinedContext)) {
    return {
      cryptoRole: 'LONG_LIVED_SIGNATURE',
      hndlExposure: 'high_horizon_forgery_risk',
      migrationPriority: 2,
      estimatedWireSizeDeltaBytes: 3309, // ML-DSA-65 delta (+3,309B; or +7,856B for SLH-DSA archival)
      rationale:
        'Long-lived trust artifact whose validity window extends into the post-2030 quantum forgery horizon.',
    };
  }

  // Short-lived auth tokens (15m-1h JWTs) and ephemeral webhooks cannot be broken retroactively by HNDL
  return {
    cryptoRole: 'EPHEMERAL_AUTH_SIGNATURE',
    hndlExposure: 'medium_2030_deprecation_target',
    migrationPriority: 3,
    estimatedWireSizeDeltaBytes: 3309,
    rationale:
      'Ephemeral authentication signature: immune to retroactive HNDL decryption, scheduled for migration ahead of NIST IR 8547 2030 deprecation.',
  };
}

/**
 * Evaluates Mosca's Theorem (`X + Y > Z`) for organizational data shelf-life and migration lead time.
 */
export function evaluateMoscaTheorem(params: MoscaParameters = {}): MoscaTheoremEvaluation {
  const X = params.dataShelfLifeYearsX ?? 10;
  const Y = params.migrationTimeYearsY ?? 2;
  const Z = params.crqcHorizonYearsZ ?? 8;

  const hndlWindowBreached = X + Y > Z;
  const marginYears = Number((Z - (X + Y)).toFixed(2));

  const summary = hndlWindowBreached
    ? `HNDL Window ACTIVE (X=${X}y + Y=${Y}y = ${X + Y}y > Z=${Z}y): data encrypted with classical RSA/ECDH today remains confidential beyond the quantum threat horizon. Migrate confidentiality vaults to X-Wing / ML-KEM immediately.`
    : `Within Mosca safety margin (X=${X}y + Y=${Y}y = ${X + Y}y <= Z=${Z}y, +${marginYears}y buffer): prioritize classical blockers first, then complete NIST IR 8547 migration before 2030.`;

  return {
    dataShelfLifeYearsX: X,
    migrationTimeYearsY: Y,
    crqcHorizonYearsZ: Z,
    hndlWindowBreached,
    marginYears,
    summary,
  };
}

export interface HndlAnalyzableFinding {
  ruleId: string;
  title: string;
  severity: AuditSeverity;
  file: string;
  line: number;
  replacementSnippet: string;
  cryptoRole: CryptographicRole;
  hndlExposure: HndlExposureLevel;
  migrationPriority: MigrationPriority | null;
  estimatedWireSizeDeltaBytes: number;
  hndlRationale: string;
}

/**
 * Builds an evidence-based, priority-ordered post-quantum migration plan from classified findings.
 */
export function buildHndlMigrationReport(
  findings: readonly HndlAnalyzableFinding[],
  moscaParams: MoscaParameters = {}
): HndlMigrationReport {
  const mosca = evaluateMoscaTheorem(moscaParams);

  let immediateClassicalBlockers = 0;
  let confidentialityHndlAtRisk = 0;
  let longLivedSignaturesAtRisk = 0;
  let ephemeralAuth2030Targets = 0;
  let quantumSafeAssets = 0;

  const grouped = new Map<string, HndlAnalyzableFinding[]>();

  for (const f of findings) {
    switch (f.cryptoRole) {
      case 'IMMEDIATE_CLASSICAL_VULNERABILITY':
        immediateClassicalBlockers += 1;
        break;
      case 'CONFIDENTIALITY_AT_REST_OR_TRANSIT':
        confidentialityHndlAtRisk += 1;
        break;
      case 'LONG_LIVED_SIGNATURE':
        longLivedSignaturesAtRisk += 1;
        break;
      case 'EPHEMERAL_AUTH_SIGNATURE':
        ephemeralAuth2030Targets += 1;
        break;
      case 'QUANTUM_SAFE_COMPLIANT':
        quantumSafeAssets += 1;
        break;
    }

    if (f.migrationPriority !== null) {
      const key = `${f.migrationPriority}::${f.ruleId}::${f.cryptoRole}`;
      const list = grouped.get(key);
      if (list) {
        list.push(f);
      } else {
        grouped.set(key, [f]);
      }
    }
  }

  const prioritizedPlan: PrioritizedMigrationItem[] = [];
  for (const items of grouped.values()) {
    const first = items[0]!;
    prioritizedPlan.push({
      priority: first.migrationPriority!,
      ruleId: first.ruleId,
      title: first.title,
      cryptoRole: first.cryptoRole,
      hndlExposure: first.hndlExposure,
      occurrences: items.length,
      locations: items.slice(0, 10).map((i) => `${i.file}:${i.line}`),
      estimatedWireSizeDeltaBytes: first.estimatedWireSizeDeltaBytes,
      replacementSnippet: first.replacementSnippet,
      rationale: first.hndlRationale,
    });
  }

  prioritizedPlan.sort((a, b) => {
    if (a.priority !== b.priority) {
      return a.priority - b.priority;
    }
    return b.occurrences - a.occurrences;
  });

  return {
    mosca,
    countsByRole: {
      immediateClassicalBlockers,
      confidentialityHndlAtRisk,
      longLivedSignaturesAtRisk,
      ephemeralAuth2030Targets,
      quantumSafeAssets,
    },
    prioritizedPlan,
  };
}
