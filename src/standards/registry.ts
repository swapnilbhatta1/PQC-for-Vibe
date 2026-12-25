import { z } from 'zod';
import rawRegistryJson from './pqc-registry.v1.json' with { type: 'json' };

export const ParameterSetEntrySchema = z.object({
  name: z.string().min(1),
  securityCategory: z.union([
    z.literal(0),
    z.literal(1),
    z.literal(2),
    z.literal(3),
    z.literal(5),
  ]),
  publicKeyBytes: z.number().int().nonnegative(),
  secretKeyBytes: z.number().int().nonnegative(),
  ciphertextOrSigBytes: z.number().int().nonnegative(),
});

export const PqcStandardRecordSchema = z.object({
  id: z.string().min(1),
  title: z.string().min(1),
  authority: z.enum(['NIST', 'IETF', 'CNSA']),
  status: z.enum(['finalized', 'draft', 'deprecated_2030', 'disallowed_2035']),
  publishedDate: z.string().min(1),
  securityCategories: z.array(
    z.union([z.literal(0), z.literal(1), z.literal(2), z.literal(3), z.literal(5)])
  ),
  parameterSets: z.array(ParameterSetEntrySchema),
  implementationStatusInRepo: z.enum([
    'supported_default',
    'supported_opt_in',
    'intentionally_excluded',
  ]),
  notes: z.string().min(1),
});

export const ClassicalDeprecationTimelineSchema = z.object({
  algorithm: z.string().min(1),
  vulnerableTo: z.string().min(1),
  hndlRisk: z.enum(['critical_for_encryption', 'horizon_forgery_only']),
  deprecatedYear: z.number().int(),
  disallowedYear: z.number().int(),
  authorityReference: z.string().min(1),
  recommendedReplacement: z.string().min(1),
});

export const PqcRegistryDocumentSchema = z.object({
  registryVersion: z.string().min(1),
  lastUpdated: z.string().min(1),
  standards: z.array(PqcStandardRecordSchema).min(1),
  classicalDeprecationTimelines: z.array(ClassicalDeprecationTimelineSchema).min(1),
});

export type PqcStandardRecord = z.infer<typeof PqcStandardRecordSchema>;
export type ClassicalDeprecationTimeline = z.infer<typeof ClassicalDeprecationTimelineSchema>;
export type PqcRegistryDocument = z.infer<typeof PqcRegistryDocumentSchema>;

const VALIDATED_REGISTRY: PqcRegistryDocument = Object.freeze(
  PqcRegistryDocumentSchema.parse(rawRegistryJson)
);

export interface ListStandardsFilter {
  authority?: 'NIST' | 'IETF' | 'CNSA';
  status?: PqcStandardRecord['status'];
  implementationStatus?: PqcStandardRecord['implementationStatusInRepo'];
}

export function listPqcStandards(
  filter: ListStandardsFilter = {}
): readonly PqcStandardRecord[] {
  return VALIDATED_REGISTRY.standards.filter((item) => {
    if (filter.authority && item.authority !== filter.authority) {
      return false;
    }
    if (filter.status && item.status !== filter.status) {
      return false;
    }
    if (
      filter.implementationStatus &&
      item.implementationStatusInRepo !== filter.implementationStatus
    ) {
      return false;
    }
    return true;
  });
}

export function getPqcStandard(idOrKeyword: string): PqcStandardRecord | null {
  const query = idOrKeyword.trim().toLowerCase();
  if (!query) {
    return null;
  }

  const exact = VALIDATED_REGISTRY.standards.find((s) => s.id.toLowerCase() === query);
  if (exact) {
    return exact;
  }

  return (
    VALIDATED_REGISTRY.standards.find(
      (s) =>
        s.id.toLowerCase().includes(query) ||
        s.title.toLowerCase().includes(query) ||
        s.parameterSets.some((p) => p.name.toLowerCase() === query)
    ) ?? null
  );
}

export function getClassicalDeprecationTimeline(
  classicalAlgorithm: string
): ClassicalDeprecationTimeline | null {
  const q = classicalAlgorithm.trim().toLowerCase();
  if (!q) {
    return null;
  }

  if (q.includes('rsa')) {
    return (
      VALIDATED_REGISTRY.classicalDeprecationTimelines.find((t) =>
        q.includes('3072') || q.includes('4096')
          ? t.algorithm.includes('3072')
          : t.algorithm.includes('2048')
      ) ?? null
    );
  }
  if (q.includes('ecdh') || q.includes('x25519')) {
    return (
      VALIDATED_REGISTRY.classicalDeprecationTimelines.find((t) =>
        t.algorithm.startsWith('ECDH')
      ) ?? null
    );
  }
  if (
    q.includes('ecdsa') ||
    q.includes('ed25519') ||
    q.includes('eddsa') ||
    q.includes('es256') ||
    q.includes('es384') ||
    q.includes('secp256k1')
  ) {
    return (
      VALIDATED_REGISTRY.classicalDeprecationTimelines.find((t) =>
        t.algorithm.startsWith('ECDSA')
      ) ?? null
    );
  }
  if (q === 'dh' || q === 'dsa' || q.includes('diffie-hellman')) {
    return (
      VALIDATED_REGISTRY.classicalDeprecationTimelines.find((t) =>
        t.algorithm.startsWith('Finite-Field')
      ) ?? null
    );
  }

  return (
    VALIDATED_REGISTRY.classicalDeprecationTimelines.find((t) =>
      t.algorithm.toLowerCase().includes(q)
    ) ?? null
  );
}

export function formatStandardsTable(): string {
  const lines: string[] = [
    '========================================================================================',
    '  PQC-for-Vibe | NIST FIPS, CNSA 2.0 & IETF Post-Quantum Standards Intelligence Registry',
    '========================================================================================',
  ];
  for (const s of VALIDATED_REGISTRY.standards) {
    lines.push(
      `[${s.id}] (${s.authority} | ${s.status.toUpperCase()} | Repo: ${s.implementationStatusInRepo})`
    );
    lines.push(`  Title : ${s.title}`);
    lines.push(`  Notes : ${s.notes}`);
    lines.push('');
  }
  lines.push('CLASSICAL DEPRECATION SCHEDULE (NIST IR 8547):');
  for (const t of VALIDATED_REGISTRY.classicalDeprecationTimelines) {
    lines.push(
      `  - ${t.algorithm}: Deprecated ${t.deprecatedYear}, Disallowed ${t.disallowedYear} (HNDL: ${t.hndlRisk})`
    );
    lines.push(`    Migrate to -> ${t.recommendedReplacement}`);
  }
  lines.push('========================================================================================');
  return lines.join('\n');
}

export const pqcStandards = {
  raw: VALIDATED_REGISTRY,
  list: listPqcStandards,
  get: getPqcStandard,
  getDeprecationTimeline: getClassicalDeprecationTimeline,
  listDeprecationTimelines: () => VALIDATED_REGISTRY.classicalDeprecationTimelines,
  formatTable: formatStandardsTable,
} as const;
