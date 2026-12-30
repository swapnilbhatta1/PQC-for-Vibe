export type ProtocolConfigKind = 'nginx-tls' | 'openssl-tls' | 'caddy-tls' | 'node-tls' | 'openssh';

export interface ProtocolConfigIssue {
  readonly id: string;
  readonly severity: 'critical' | 'high' | 'medium';
  readonly line: number;
  readonly title: string;
  readonly matchedDirective: string;
  readonly hndlImpact: string;
  readonly recommendedFix: string;
}

export interface ProtocolConfigValidationReport {
  readonly file: string;
  readonly kind: ProtocolConfigKind;
  readonly pqcReady: boolean;
  readonly tls13Enforced?: boolean;
  readonly hybridGroupsDetected: readonly string[];
  readonly issues: readonly ProtocolConfigIssue[];
  readonly remediationConfigSnippet: string;
}

const STANDARD_TLS_HYBRID_GROUPS = [
  'X25519MLKEM768',
  'SecP256r1MLKEM768',
  'SecP384r1MLKEM1024',
] as const;

const LEGACY_DRAFT_TLS_GROUPS = ['X25519Kyber768Draft00', 'X25519Kyber512Draft00'] as const;

const MODERN_OPENSSH_PQ_KEX = [
  'mlkem768x25519-sha256',
  'sntrup761x25519-sha512@openssh.com',
  'sntrup761x25519-sha512',
] as const;

const BROKEN_SSH_KEX = [
  'diffie-hellman-group1-sha1',
  'diffie-hellman-group14-sha1',
  'diffie-hellman-group-exchange-sha1',
] as const;

const NGINX_REMEDIATION_SNIPPET = `# OpenSSL 3.5+ / Nginx Post-Quantum Hybrid TLS 1.3 Configuration
ssl_protocols TLSv1.3;
ssl_ecdh_curve X25519MLKEM768:SecP256r1MLKEM768:X25519:secp256r1;
ssl_prefer_server_ciphers off;`;

const OPENSSL_REMEDIATION_SNIPPET = `# OpenSSL 3.5+ openssl.cnf Hybrid Post-Quantum Groups
[ssl_sect]
system_default = system_default_sect

[system_default_sect]
MinProtocol = TLSv1.3
Groups = X25519MLKEM768:SecP256r1MLKEM768:X25519:P-256`;

const OPENSSH_REMEDIATION_SNIPPET = `# OpenSSH 9.9+ Post-Quantum Hybrid Key Exchange (sshd_config / ssh_config)
KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256`;

/**
 * Infers whether a file path or filename represents a TLS / Ingress or OpenSSH protocol config.
 */
export function detectProtocolConfigKind(
  filePath: string,
  content?: string
): ProtocolConfigKind | null {
  const normalized = filePath.replace(/\\/g, '/').toLowerCase();
  const base = normalized.slice(normalized.lastIndexOf('/') + 1);

  if (base === 'sshd_config' || base === 'ssh_config' || base.endsWith('.sshd_config')) {
    return 'openssh';
  }
  if (base === 'nginx.conf' || (base.endsWith('.conf') && content?.includes('ssl_protocols'))) {
    return 'nginx-tls';
  }
  if (base === 'openssl.cnf' || base.endsWith('.cnf')) {
    return 'openssl-tls';
  }
  if (base === 'caddyfile' || base.startsWith('caddyfile.')) {
    return 'caddy-tls';
  }
  if (
    content &&
    (/\bKexAlgorithms\b/i.test(content) && !base.endsWith('.ts') && !base.endsWith('.js'))
  ) {
    return 'openssh';
  }
  if (
    content &&
    /\.[cm]?[jt]sx?$/.test(base) &&
    content.split(/\r?\n/).some((line) =>
      !/^\s*(?:\/\/|\/\*|\*)/.test(line) &&
      /\b(?:ecdhCurve['"]?\s*[:=]\s*['"`]|minVersion['"]?\s*[:=]\s*['"`]TLSv1)/.test(line)
    )
  ) {
    return 'node-tls';
  }
  return null;
}

/**
 * Validates Nginx, OpenSSL 3.5+, Caddy, Node `tls.TlsOptions`, and OpenSSH configurations
 * for post-quantum hybrid key-exchange readiness (`X25519MLKEM768`, `mlkem768x25519-sha256`).
 */
export function validateProtocolConfigText(
  content: string,
  virtualFilePath: string,
  explicitKind?: ProtocolConfigKind
): ProtocolConfigValidationReport | null {
  const kind = explicitKind ?? detectProtocolConfigKind(virtualFilePath, content);
  if (!kind) {
    return null;
  }

  const lines = content.split(/\r?\n/);
  const issues: ProtocolConfigIssue[] = [];
  const hybridGroupsDetected = new Set<string>();

  if (kind === 'openssh') {
    let sawKexDirective = false;

    for (let idx = 0; idx < lines.length; idx++) {
      const rawLine = lines[idx]!;
      const stripped = rawLine.replace(/#.*$/, '').trim();
      if (!stripped) continue;

      const kexMatch = /^KexAlgorithms\s+(.+)$/i.exec(stripped);
      if (kexMatch) {
        sawKexDirective = true;
        const kexList = kexMatch[1]!
          .replace(/^[+-^]/, '')
          .split(',')
          .map((s) => s.trim())
          .filter(Boolean);

        for (const alg of kexList) {
          if ((MODERN_OPENSSH_PQ_KEX as readonly string[]).includes(alg)) {
            hybridGroupsDetected.add(alg);
          }
          if ((BROKEN_SSH_KEX as readonly string[]).includes(alg.toLowerCase())) {
            issues.push({
              id: 'PQC-PROTO-SSH-001',
              severity: 'critical',
              line: idx + 1,
              title: 'Broken SHA-1 / Oakley Group Diffie-Hellman SSH KEX Enabled',
              matchedDirective: '[directive redacted]',
              hndlImpact:
                'Vulnerable to both classical Logjam/SHA-1 attacks today and retroactive quantum HNDL decryption.',
              recommendedFix: OPENSSH_REMEDIATION_SNIPPET,
            });
          }
        }

        if (hybridGroupsDetected.size === 0) {
          issues.push({
            id: 'PQC-PROTO-SSH-002',
            severity: 'high',
            line: idx + 1,
            title: 'Classical-Only OpenSSH Key Exchange (Missing Hybrid ML-KEM / sntrup761)',
            matchedDirective: '[directive redacted]',
            hndlImpact:
              'Recorded SSH sessions using classical curve25519-sha256 or ecdh-sha2-nistp256 are exposed to Harvest-Now, Decrypt-Later (HNDL).',
            recommendedFix: OPENSSH_REMEDIATION_SNIPPET,
          });
        } else {
          const firstKex = kexList[0] ?? '';
          if (!(MODERN_OPENSSH_PQ_KEX as readonly string[]).includes(firstKex)) {
            issues.push({
              id: 'PQC-PROTO-SSH-003',
              severity: 'medium',
              line: idx + 1,
              title: 'Post-Quantum Hybrid SSH KEX Not Prioritized First',
              matchedDirective: '[directive redacted]',
              hndlImpact:
                'OpenSSH negotiates the first mutually supported KexAlgorithm; placing classical KEX before mlkem768x25519-sha256 prevents PQ negotiation.',
              recommendedFix: OPENSSH_REMEDIATION_SNIPPET,
            });
          }
        }
      }
    }

    if (!sawKexDirective) {
      issues.push({
        id: 'PQC-PROTO-SSH-004',
        severity: 'medium',
        line: 1,
        title: 'Explicit Post-Quantum KexAlgorithms Pinning Missing in SSH Config',
        matchedDirective: '(implicit OpenSSH defaults)',
        hndlImpact:
          'Older OpenSSH (<9.0) defaults to classical curve25519-sha256; explicitly pin mlkem768x25519-sha256 (OpenSSH 9.9+) & sntrup761x25519-sha512@openssh.com.',
        recommendedFix: OPENSSH_REMEDIATION_SNIPPET,
      });
    }

    return {
      file: virtualFilePath,
      kind,
      pqcReady: hybridGroupsDetected.size > 0 && issues.length === 0,
      hybridGroupsDetected: [...hybridGroupsDetected],
      issues,
      remediationConfigSnippet: OPENSSH_REMEDIATION_SNIPPET,
    };
  }

  // TLS Configurations (Nginx, OpenSSL, Caddy, Node tls.TlsOptions)
  let tls13Present = false;
  let legacyTlsPresent = false;
  let sawGroupDirective = false;

  const snippet = kind === 'openssl-tls' ? OPENSSL_REMEDIATION_SNIPPET : NGINX_REMEDIATION_SNIPPET;

  for (let idx = 0; idx < lines.length; idx++) {
    const rawLine = lines[idx]!;
    const stripped = rawLine.replace(/#.*$/, '').replace(/\/\/.*$/, '').trim();
    if (!stripped) continue;

    // 1. Check TLS protocol version enforcement
    if (
      /\b(?:ssl_protocols|MinProtocol|protocols|minVersion)\b/i.test(stripped)
    ) {
      if (/\bTLSv1\.3\b/i.test(stripped) || /\btls1\.3\b/i.test(stripped)) {
        tls13Present = true;
      }
      if (/\bTLSv1(?:\.0|\.1)?\b(?!\.2|\.3)/i.test(stripped) || /\btls1_[01]\b/i.test(stripped)) {
        legacyTlsPresent = true;
        issues.push({
          id: 'PQC-PROTO-TLS-001',
          severity: 'critical',
          line: idx + 1,
          title: 'Deprecated TLS 1.0 / TLS 1.1 Protocol Enabled (RFC 8996 Disallowed)',
          matchedDirective: '[directive redacted]',
          hndlImpact:
            'Deprecated TLS 1.0/1.1 lacks modern AEAD cipher guarantees and blocks TLS 1.3 hybrid ML-KEM key exchange.',
          recommendedFix: snippet,
        });
      }
    }

    // 2. Check static RSA key exchange (`kRSA` / `TLS_RSA_WITH_*`)
    if (/\b(?:kRSA|TLS_RSA_WITH_|AES256-GCM-SHA384)\b/.test(stripped) && /\bssl_ciphers\b/i.test(stripped)) {
      if (/\bkRSA\b|TLS_RSA_WITH_/.test(stripped)) {
        issues.push({
          id: 'PQC-PROTO-TLS-002',
          severity: 'critical',
          line: idx + 1,
          title: 'Non-Forward-Secret Static RSA TLS Key Exchange Enabled',
          matchedDirective: '[directive redacted]',
          hndlImpact:
            'Static RSA lacks forward secrecy and allows total passive decryption of all recorded sessions upon RSA key compromise or quantum factoring.',
          recommendedFix: snippet,
        });
      }
    }

    // 3. Check Hybrid Post-Quantum Named Groups (`ssl_ecdh_curve`, `Groups`, `Curves`, `ecdhCurve`)
    if (/\b(?:ssl_ecdh_curve|Groups|Curves|ecdhCurve)\b/i.test(stripped)) {
      sawGroupDirective = true;
      for (const stdGroup of STANDARD_TLS_HYBRID_GROUPS) {
        if (stripped.includes(stdGroup)) {
          hybridGroupsDetected.add(stdGroup);
        }
      }

      for (const draftGroup of LEGACY_DRAFT_TLS_GROUPS) {
        if (stripped.includes(draftGroup)) {
          issues.push({
            id: 'PQC-PROTO-TLS-003',
            severity: 'medium',
            line: idx + 1,
            title: `Pre-Standard Kyber Draft TLS Group (${draftGroup}) Configured`,
            matchedDirective: '[directive redacted]',
            hndlImpact:
              'Pre-FIPS 203 X25519Kyber768Draft00 is being removed by Chrome, Cloudflare, and OpenSSL 3.5 in favor of finalized X25519MLKEM768.',
            recommendedFix: snippet,
          });
        }
      }

      if (hybridGroupsDetected.size === 0) {
        issues.push({
          id: 'PQC-PROTO-TLS-004',
          severity: 'high',
          line: idx + 1,
          title: 'Classical-Only ECDHE Groups Configured (Missing X25519MLKEM768)',
          matchedDirective: '[directive redacted]',
          hndlImpact:
            'Classical X25519 / P-256 TLS handshakes are exposed to passive Harvest-Now, Decrypt-Later (HNDL) traffic capture.',
          recommendedFix: snippet,
        });
      } else {
        // Verify hybrid group is ordered BEFORE standalone X25519
        const xwingIdx = stripped.indexOf('X25519MLKEM768');
        const secpIdx = stripped.indexOf('SecP256r1MLKEM768');
        const firstHybridIdx = Math.min(
          xwingIdx >= 0 ? xwingIdx : Infinity,
          secpIdx >= 0 ? secpIdx : Infinity
        );
        const standaloneMatch = /(?:^|[:\s'"])(X25519|prime256v1|secp256r1)(?:[:\s'";]|$)/.exec(
          stripped
        );
        if (standaloneMatch && standaloneMatch.index < firstHybridIdx) {
          issues.push({
            id: 'PQC-PROTO-TLS-005',
            severity: 'medium',
            line: idx + 1,
            title: 'Classical ECDHE Group Ordered Ahead of Hybrid ML-KEM Group',
            matchedDirective: '[directive redacted]',
            hndlImpact:
              'Placing standalone X25519/P-256 before X25519MLKEM768 causes TLS 1.3 clients offering classical shares first to skip PQ key exchange.',
            recommendedFix: snippet,
          });
        }
      }
    }
  }

  if (!tls13Present) {
    issues.push({
      id: 'PQC-PROTO-TLS-006',
      severity: 'high',
      line: 1,
      title: 'TLS 1.3 Not Explicitly Enabled (Required for Hybrid ML-KEM Key Exchange)',
      matchedDirective: '(missing TLSv1.3 protocol directive)',
      hndlImpact:
        'IETF hybrid post-quantum key exchange (X25519MLKEM768) is only defined for TLS 1.3.',
      recommendedFix: snippet,
    });
  }

  if (!sawGroupDirective) {
    issues.push({
      id: 'PQC-PROTO-TLS-007',
      severity: 'high',
      line: 1,
      title: 'No Hybrid Post-Quantum TLS Named Groups Configured (X25519MLKEM768)',
      matchedDirective: '(missing ssl_ecdh_curve / Groups directive)',
      hndlImpact:
        'Without explicit X25519MLKEM768:X25519 group configuration on OpenSSL 3.5+ / Nginx, handshakes may remain classical-only.',
      recommendedFix: snippet,
    });
  }

  return {
    file: virtualFilePath,
    kind,
    pqcReady: tls13Present && !legacyTlsPresent && hybridGroupsDetected.size > 0 && issues.length === 0,
    tls13Enforced: tls13Present && !legacyTlsPresent,
    hybridGroupsDetected: [...hybridGroupsDetected],
    issues,
    remediationConfigSnippet: snippet,
  };
}
