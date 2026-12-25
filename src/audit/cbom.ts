import { randomBytes, toHex } from '../utils/encoding.js';
import type { AuditFinding, AuditSummaryReport } from './scanner.js';

/**
 * CycloneDX v1.6 Cryptographic Bill of Materials (CBOM) Data Model.
 * Compliant with OWASP CycloneDX 1.6 `cryptographic-asset` & `cryptoProperties` schema.
 */
export interface CycloneDxCbomComponent {
  type: 'cryptographic-asset';
  'bom-ref': string;
  name: string;
  description: string;
  cryptoProperties: {
    assetType: 'algorithm' | 'related-crypto-material';
    algorithmProperties?: {
      primitive: string;
      executionEnvironment: 'software-plain-ram';
      classicalSecurityLevel: number;
      nistQuantumSecurityCategory: 0 | 1 | 2 | 3 | 5;
    };
    oid?: string;
  };
  evidence: {
    occurrences: Array<{
      location: string;
      line: number;
      offset: number;
      additionalContext: string;
    }>;
  };
  properties: Array<{
    name: string;
    value: string;
  }>;
}

export interface CycloneDxCbomVulnerability {
  id: string;
  source: {
    name: 'PQC-for-Vibe Static Cryptographic Auditor';
    url: 'https://github.com/swapnilbhatta1/PQC-for-Vibe';
  };
  ratings: Array<{
    severity: 'critical' | 'high';
    method: 'other';
  }>;
  description: string;
  recommendation: string;
  affects: Array<{
    ref: string;
  }>;
}

export interface CycloneDxCbomDocument {
  bomFormat: 'CycloneDX';
  specVersion: '1.6';
  serialNumber: string;
  version: 1;
  metadata: {
    timestamp: string;
    tools: {
      components: Array<{
        type: 'application';
        name: 'pqc-for-vibe';
        version: string;
      }>;
    };
    component: {
      type: 'application';
      name: string;
      'bom-ref': 'target-application';
    };
    properties: Array<{
      name: string;
      value: string;
    }>;
  };
  components: CycloneDxCbomComponent[];
  vulnerabilities: CycloneDxCbomVulnerability[];
}

function formatUuidV4(): string {
  const bytes = randomBytes(16);
  bytes[6] = (bytes[6]! & 0x0f) | 0x40;
  bytes[8] = (bytes[8]! & 0x3f) | 0x80;
  const hex = toHex(bytes);
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20, 32)}`;
}

/**
 * Generates a CycloneDX v1.6 Cryptographic Bill of Materials (`cbom.json`) from an `AuditSummaryReport`.
 * Groups occurrences by `(ruleId, algorithmFamily)` and attaches NIST Quantum Security Categories
 * and migration compliance metadata for enterprise, SaaS, and fintech audits.
 */
export function generateCycloneDxCbom(
  report: AuditSummaryReport,
  projectName: string = 'audited-workspace',
  toolVersion: string = '1.0.0'
): CycloneDxCbomDocument {
  const groupedFindings = new Map<string, AuditFinding[]>();

  for (const finding of report.allFindings) {
    const key = `${finding.ruleId}::${finding.algorithmFamily}`;
    const bucket = groupedFindings.get(key);
    if (bucket) {
      bucket.push(finding);
    } else {
      groupedFindings.set(key, [finding]);
    }
  }

  const components: CycloneDxCbomComponent[] = [];
  const vulnerabilities: CycloneDxCbomVulnerability[] = [];

  let index = 1;
  for (const group of groupedFindings.values()) {
    const representative = group[0]!;
    const bomRef = `crypto-asset-${index++}-${representative.ruleId.toLowerCase()}`;
    const isMaterial = representative.primitive === 'secret-material';

    components.push({
      type: 'cryptographic-asset',
      'bom-ref': bomRef,
      name: representative.algorithmFamily,
      description: representative.description,
      cryptoProperties: {
        assetType: isMaterial ? 'related-crypto-material' : 'algorithm',
        ...(!isMaterial
          ? {
              algorithmProperties: {
                primitive: representative.primitive,
                executionEnvironment: 'software-plain-ram',
                classicalSecurityLevel: representative.classicalSecurityBits,
                nistQuantumSecurityCategory: representative.nistQuantumSecurityCategory,
              },
            }
          : {}),
        ...(representative.oid !== undefined ? { oid: representative.oid } : {}),
      },
      evidence: {
        occurrences: group.map((item) => ({
          location: item.file,
          line: item.line,
          offset: item.column,
          additionalContext: item.matchedSnippet,
        })),
      },
      properties: [
        { name: 'pqc-vibe:ruleId', value: representative.ruleId },
        { name: 'pqc-vibe:migrationStatus', value: representative.migrationStatus },
        {
          name: 'pqc-vibe:nistIr8547Compliant',
          value: representative.severity === 'safe' ? 'true' : 'false',
        },
      ],
    });

    if (representative.severity === 'critical' || representative.severity === 'high') {
      vulnerabilities.push({
        id: representative.ruleId,
        source: {
          name: 'PQC-for-Vibe Static Cryptographic Auditor',
          url: 'https://github.com/swapnilbhatta1/PQC-for-Vibe',
        },
        ratings: [
          {
            severity: representative.severity,
            method: 'other',
          },
        ],
        description: `${representative.title}: ${representative.description}`,
        recommendation:
          representative.replacementSnippet ||
          'Migrate to hybrid NIST FIPS 203/204/205 primitives via pqc-for-vibe.',
        affects: [{ ref: bomRef }],
      });
    }
  }

  return {
    bomFormat: 'CycloneDX',
    specVersion: '1.6',
    serialNumber: `urn:uuid:${formatUuidV4()}`,
    version: 1,
    metadata: {
      timestamp: report.scannedAtUtc,
      tools: {
        components: [
          {
            type: 'application',
            name: 'pqc-for-vibe',
            version: toolVersion,
          },
        ],
      },
      component: {
        type: 'application',
        name: projectName,
        'bom-ref': 'target-application',
      },
      properties: [
        { name: 'pqc-vibe:quantumReadinessScore', value: String(report.quantumReadinessScore) },
        { name: 'pqc-vibe:grade', value: report.grade },
        { name: 'pqc-vibe:filesScanned', value: String(report.filesScanned) },
      ],
    },
    components,
    vulnerabilities,
  };
}
