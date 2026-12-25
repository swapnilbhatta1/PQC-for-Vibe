/**
 * Uniform Constant-Message Cryptographic Error Hierarchy.
 *
 * Security Invariant:
 * Decryption and authentication failures MUST throw a uniform constant message
 * (`PqcAuthenticationError`) regardless of whether failure occurred during
 * implicit-rejection KEM KEK unwrap, header/AAD verification, or payload GCM
 * tag verification. This prevents chosen-ciphertext (CCA2) padding/format oracles.
 */

export type PqcErrorCode =
  | 'PQC_AUTHENTICATION_FAILED'
  | 'PQC_INVALID_KEY_LENGTH'
  | 'PQC_KEY_ID_MISMATCH'
  | 'PQC_WIRE_FORMAT_ERROR'
  | 'PQC_DOMAIN_CONTEXT_ERROR'
  | 'PQC_TOKEN_EXPIRED'
  | 'PQC_TOKEN_INVALID'
  | 'PQC_WEBHOOK_VERIFICATION_FAILED'
  | 'PQC_LICENSE_INVALID'
  | 'PQC_INVALID_ARGUMENT';

export class PqcError extends Error {
  public readonly code: PqcErrorCode;

  constructor(code: PqcErrorCode, message: string) {
    super(message);
    this.name = new.target.name;
    this.code = code;
    Object.setPrototypeOf(this, new.target.prototype);
  }
}

/**
 * Thrown uniformly whenever AEAD decryption, DEK unwrapping, or AAD binding fails.
 * Always emits the exact constant string `"Envelope authentication failed"`.
 */
export class PqcAuthenticationError extends PqcError {
  public static readonly UNIFORM_MESSAGE = 'Envelope authentication failed';

  constructor(message: string = PqcAuthenticationError.UNIFORM_MESSAGE) {
    super('PQC_AUTHENTICATION_FAILED', message);
  }
}

/**
 * Thrown before executing cryptographic math if a public key, secret key, seed,
 * or signature buffer does not match exact NIST FIPS byte lengths.
 */
export class PqcKeyLengthError extends PqcError {
  constructor(keyLabel: string, expectedBytes: number, actualBytes: number) {
    super(
      'PQC_INVALID_KEY_LENGTH',
      `Invalid ${keyLabel} length: expected ${expectedBytes} bytes, got ${actualBytes} bytes`
    );
  }
}

/**
 * Thrown when an envelope's 8-byte Key ID (`kid`) does not match any provided decryption key.
 */
export class PqcKeyIdMismatchError extends PqcError {
  constructor(envelopeKidHex: string) {
    super(
      'PQC_KEY_ID_MISMATCH',
      `No matching secret key found for envelope key ID (kid=${envelopeKidHex})`
    );
  }
}

/**
 * Thrown when binary wire magic bytes, algorithm IDs, or Base64URL encodings are malformed.
 */
export class PqcWireFormatError extends PqcError {
  constructor(message: string = 'Malformed PQC wire envelope') {
    super('PQC_WIRE_FORMAT_ERROR', message);
  }
}

/**
 * Thrown when a FIPS 204/205 domain-separation context string is empty or exceeds 255 bytes.
 */
export class PqcContextError extends PqcError {
  constructor(message: string) {
    super('PQC_DOMAIN_CONTEXT_ERROR', message);
  }
}

/**
 * Thrown when a PQT1 token fails signature verification, structural parsing, or claim checks.
 */
export class PqcTokenError extends PqcError {
  constructor(
    message: string = 'Token verification failed',
    code: 'PQC_TOKEN_EXPIRED' | 'PQC_TOKEN_INVALID' = 'PQC_TOKEN_INVALID'
  ) {
    super(code, message);
  }
}

/**
 * Thrown when a signed webhook fails timestamp freshness, nonce format, or hybrid signature verification.
 */
export class PqcWebhookError extends PqcError {
  constructor(message: string = 'Webhook signature verification failed') {
    super('PQC_WEBHOOK_VERIFICATION_FAILED', message);
  }
}

/**
 * Thrown when an offline license certificate or QR warranty voucher is invalid or expired.
 */
export class PqcLicenseError extends PqcError {
  constructor(message: string = 'License verification failed') {
    super('PQC_LICENSE_INVALID', message);
  }
}

/**
 * Thrown when caller arguments violate API preconditions.
 */
export class PqcInvalidArgumentError extends PqcError {
  constructor(message: string) {
    super('PQC_INVALID_ARGUMENT', message);
  }
}
