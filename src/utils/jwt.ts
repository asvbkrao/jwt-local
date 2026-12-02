export type JwtAlgorithm =
  | 'HS256'
  | 'HS384'
  | 'HS512'
  | 'RS256'
  | 'RS384'
  | 'RS512'
  | 'PS256'
  | 'PS384'
  | 'PS512'
  | 'ES256'
  | 'ES384'
  | 'ES512';

export type AlgorithmFamily = 'HMAC' | 'RSA' | 'RSA-PSS' | 'ECDSA';

export interface AlgorithmSpec {
  alg: JwtAlgorithm;
  family: AlgorithmFamily;
  hash: 'SHA-256' | 'SHA-384' | 'SHA-512';
  asymmetric: boolean;
  description: string;
  keyRequirement: string;
  namedCurve?: 'P-256' | 'P-384' | 'P-521';
  saltLength?: number;
}

export const SUPPORTED_ALGORITHMS: AlgorithmSpec[] = [
  {
    alg: 'HS256',
    family: 'HMAC',
    hash: 'SHA-256',
    asymmetric: false,
    description: 'HMAC using SHA-256',
    keyRequirement: 'Shared secret (min 256 bits recommended)',
  },
  {
    alg: 'HS384',
    family: 'HMAC',
    hash: 'SHA-384',
    asymmetric: false,
    description: 'HMAC using SHA-384',
    keyRequirement: 'Shared secret (min 384 bits recommended)',
  },
  {
    alg: 'HS512',
    family: 'HMAC',
    hash: 'SHA-512',
    asymmetric: false,
    description: 'HMAC using SHA-512',
    keyRequirement: 'Shared secret (min 512 bits recommended)',
  },
  {
    alg: 'RS256',
    family: 'RSA',
    hash: 'SHA-256',
    asymmetric: true,
    description: 'RSASSA-PKCS1-v1_5 using SHA-256',
    keyRequirement: 'RSA key pair (2048+ bits)',
  },
  {
    alg: 'RS384',
    family: 'RSA',
    hash: 'SHA-384',
    asymmetric: true,
    description: 'RSASSA-PKCS1-v1_5 using SHA-384',
    keyRequirement: 'RSA key pair (2048+ bits)',
  },
  {
    alg: 'RS512',
    family: 'RSA',
    hash: 'SHA-512',
    asymmetric: true,
    description: 'RSASSA-PKCS1-v1_5 using SHA-512',
    keyRequirement: 'RSA key pair (2048+ bits)',
  },
  {
    alg: 'PS256',
    family: 'RSA-PSS',
    hash: 'SHA-256',
    asymmetric: true,
    description: 'RSASSA-PSS using SHA-256 and MGF1',
    keyRequirement: 'RSA key pair (2048+ bits)',
    saltLength: 32,
  },
  {
    alg: 'PS384',
    family: 'RSA-PSS',
    hash: 'SHA-384',
    asymmetric: true,
    description: 'RSASSA-PSS using SHA-384 and MGF1',
    keyRequirement: 'RSA key pair (2048+ bits)',
    saltLength: 48,
  },
  {
    alg: 'PS512',
    family: 'RSA-PSS',
    hash: 'SHA-512',
    asymmetric: true,
    description: 'RSASSA-PSS using SHA-512 and MGF1',
    keyRequirement: 'RSA key pair (2048+ bits)',
    saltLength: 64,
  },
  {
    alg: 'ES256',
    family: 'ECDSA',
    hash: 'SHA-256',
    asymmetric: true,
    description: 'ECDSA using P-256 curve and SHA-256',
    keyRequirement: 'ECDSA P-256 key pair',
    namedCurve: 'P-256',
  },
  {
    alg: 'ES384',
    family: 'ECDSA',
    hash: 'SHA-384',
    asymmetric: true,
    description: 'ECDSA using P-384 curve and SHA-384',
    keyRequirement: 'ECDSA P-384 key pair',
    namedCurve: 'P-384',
  },
  {
    alg: 'ES512',
    family: 'ECDSA',
    hash: 'SHA-512',
    asymmetric: true,
    description: 'ECDSA using P-521 curve and SHA-512',
    keyRequirement: 'ECDSA P-521 key pair',
    namedCurve: 'P-521',
  },
];

export const ALGORITHM_MAP: Record<JwtAlgorithm, AlgorithmSpec> = SUPPORTED_ALGORITHMS.reduce(
  (acc, item) => {
    acc[item.alg] = item;
    return acc;
  },
  {} as Record<JwtAlgorithm, AlgorithmSpec>,
);

export function isSupportedAlgorithm(alg: unknown): alg is JwtAlgorithm {
  return typeof alg === 'string' && alg in ALGORITHM_MAP;
}

export function isAsymmetricAlgorithm(alg: string): boolean {
  if (!isSupportedAlgorithm(alg)) return false;
  return ALGORITHM_MAP[alg].asymmetric;
}

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder('utf-8', { fatal: false });

export function bytesToBase64(bytes: Uint8Array): string {
  let binary = '';
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    const chunk = bytes.subarray(i, i + chunkSize);
    binary += String.fromCharCode(...chunk);
  }
  return btoa(binary);
}

export function base64ToBytes(base64: string): Uint8Array {
  const cleaned = base64.replace(/\s+/g, '');
  const binary = atob(cleaned);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

export function bytesToBase64Url(bytes: Uint8Array): string {
  return bytesToBase64(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

export function base64UrlToBytes(input: string): Uint8Array {
  const trimmed = input.trim();
  if (!/^[A-Za-z0-9\-_]*={0,2}$/.test(trimmed)) {
    throw new Error('Invalid Base64URL characters');
  }
  let base64 = trimmed.replace(/-/g, '+').replace(/_/g, '/');
  const mod = base64.length % 4;
  if (mod === 1) {
    throw new Error('Invalid Base64URL length');
  }
  if (mod === 2) base64 += '==';
  else if (mod === 3) base64 += '=';
  return base64ToBytes(base64);
}

export function utf8ToBase64Url(text: string): string {
  return bytesToBase64Url(textEncoder.encode(text));
}

export function base64UrlToUtf8(input: string): string {
  return textDecoder.decode(base64UrlToBytes(input));
}

export function normalizeTokenInput(raw: string): string {
  const trimmed = raw.trim();
  if (/^bearer\s+/i.test(trimmed)) {
    return trimmed.replace(/^bearer\s+/i, '').trim();
  }
  return trimmed;
}

export interface ParsedJwt {
  raw: string;
  parts: string[];
  headerSegment: string;
  payloadSegment: string;
  signatureSegment: string;
  header: Record<string, unknown> | null;
  payload: Record<string, unknown> | null;
  headerJson: string;
  payloadJson: string;
  alg: string | null;
  isValidStructure: boolean;
  isUnsecuredAlgNone: boolean;
  errors: string[];
  warnings: string[];
  byteLength: number;
}

export function parseJwt(rawInput: string): ParsedJwt {
  const normalized = normalizeTokenInput(rawInput);
  const byteLength = textEncoder.encode(normalized).length;

  if (!normalized) {
    return {
      raw: '',
      parts: [],
      headerSegment: '',
      payloadSegment: '',
      signatureSegment: '',
      header: null,
      payload: null,
      headerJson: '',
      payloadJson: '',
      alg: null,
      isValidStructure: false,
      isUnsecuredAlgNone: false,
      errors: ['Paste or generate a JWT to inspect it.'],
      warnings: [],
      byteLength: 0,
    };
  }

  const parts = normalized.split('.');
  const headerSegment = parts[0] ?? '';
  const payloadSegment = parts[1] ?? '';
  const signatureSegment = parts[2] ?? '';
  const errors: string[] = [];
  const warnings: string[] = [];

  if (parts.length !== 3) {
    errors.push(`Expected 3 dot-separated segments, found ${parts.length}.`);
  }

  let header: Record<string, unknown> | null = null;
  let headerJson = '';
  if (headerSegment) {
    try {
      const decodedHeader = base64UrlToUtf8(headerSegment);
      const parsed = JSON.parse(decodedHeader);
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        header = parsed as Record<string, unknown>;
        headerJson = JSON.stringify(parsed, null, 2);
      } else {
        errors.push('JWT header must decode to a JSON object.');
        headerJson = decodedHeader;
      }
    } catch {
      errors.push('Header segment is not valid Base64URL-encoded JSON.');
    }
  } else {
    errors.push('Missing header segment.');
  }

  let payload: Record<string, unknown> | null = null;
  let payloadJson = '';
  if (payloadSegment) {
    try {
      const decodedPayload = base64UrlToUtf8(payloadSegment);
      const parsed = JSON.parse(decodedPayload);
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        payload = parsed as Record<string, unknown>;
        payloadJson = JSON.stringify(parsed, null, 2);
      } else {
        errors.push('JWT payload must decode to a JSON object.');
        payloadJson = decodedPayload;
      }
    } catch {
      errors.push('Payload segment is not valid Base64URL-encoded JSON.');
    }
  } else {
    errors.push('Missing payload segment.');
  }

  const alg = typeof header?.alg === 'string' ? header.alg : null;
  const isUnsecuredAlgNone = alg !== null && alg.toLowerCase() === 'none';

  if (isUnsecuredAlgNone) {
    warnings.push('Unsecured JWT (alg: "none"). Never accept unsigned tokens for authentication.');
  } else if (alg && !isSupportedAlgorithm(alg)) {
    warnings.push(`Algorithm "${alg}" is not supported for local Web Crypto verification.`);
  }

  if (parts.length === 3 && !signatureSegment && !isUnsecuredAlgNone) {
    warnings.push('Signature segment is empty.');
  }

  return {
    raw: normalized,
    parts,
    headerSegment,
    payloadSegment,
    signatureSegment,
    header,
    payload,
    headerJson,
    payloadJson,
    alg,
    isValidStructure: parts.length === 3 && header !== null && payload !== null && errors.length === 0,
    isUnsecuredAlgNone,
    errors,
    warnings,
    byteLength,
  };
}

export interface ClaimStatus {
  expired: boolean;
  notYetValid: boolean;
  expDate?: string;
  nbfDate?: string;
  iatDate?: string;
  expRelative?: string;
  nbfRelative?: string;
  iatRelative?: string;
}

export function formatRelativeTime(unixSeconds: number, nowMs: number = Date.now()): string {
  const diffSec = Math.round(unixSeconds - nowMs / 1000);
  const abs = Math.abs(diffSec);

  if (abs < 5) return 'just now';

  const units: Array<[string, number]> = [
    ['year', 31536000],
    ['day', 86400],
    ['hour', 3600],
    ['min', 60],
    ['sec', 1],
  ];

  const parts: string[] = [];
  let remaining = abs;
  for (const [label, secondsPerUnit] of units) {
    if (remaining >= secondsPerUnit) {
      const count = Math.floor(remaining / secondsPerUnit);
      remaining %= secondsPerUnit;
      parts.push(`${count} ${label}${count === 1 ? '' : 's'}`);
      if (parts.length === 2) break;
    }
  }

  const phrase = parts.join(' ');
  return diffSec > 0 ? `in ${phrase}` : `${phrase} ago`;
}

export function formatUnixTimestamp(unixSeconds: number): string {
  const date = new Date(unixSeconds * 1000);
  if (Number.isNaN(date.getTime())) return 'Invalid timestamp';
  return date.toISOString().replace('T', ' ').replace(/\.\d{3}Z$/, ' UTC');
}

export function inspectTemporalClaims(
  payload: Record<string, unknown> | null,
  nowMs: number = Date.now(),
): ClaimStatus {
  if (!payload) {
    return { expired: false, notYetValid: false };
  }
  const nowSec = nowMs / 1000;
  const status: ClaimStatus = {
    expired: false,
    notYetValid: false,
  };

  if (typeof payload.exp === 'number' && Number.isFinite(payload.exp)) {
    status.expired = payload.exp <= nowSec;
    status.expDate = formatUnixTimestamp(payload.exp);
    status.expRelative = formatRelativeTime(payload.exp, nowMs);
  }
  if (typeof payload.nbf === 'number' && Number.isFinite(payload.nbf)) {
    status.notYetValid = payload.nbf > nowSec;
    status.nbfDate = formatUnixTimestamp(payload.nbf);
    status.nbfRelative = formatRelativeTime(payload.nbf, nowMs);
  }
  if (typeof payload.iat === 'number' && Number.isFinite(payload.iat)) {
    status.iatDate = formatUnixTimestamp(payload.iat);
    status.iatRelative = formatRelativeTime(payload.iat, nowMs);
  }
  return status;
}

export interface RegisteredClaimInfo {
  claim: string;
  name: string;
  rfc: string;
  description: string;
  isTimestamp?: boolean;
}

export const REGISTERED_CLAIMS: RegisteredClaimInfo[] = [
  {
    claim: 'iss',
    name: 'Issuer',
    rfc: 'RFC 7519 §4.1.1',
    description: 'Identifies the principal that issued the JWT.',
  },
  {
    claim: 'sub',
    name: 'Subject',
    rfc: 'RFC 7519 §4.1.2',
    description: 'Identifies the principal that is the subject of the JWT.',
  },
  {
    claim: 'aud',
    name: 'Audience',
    rfc: 'RFC 7519 §4.1.3',
    description: 'Identifies the recipient(s) that the JWT is intended for.',
  },
  {
    claim: 'exp',
    name: 'Expiration Time',
    rfc: 'RFC 7519 §4.1.4',
    description: 'NumericDate on or after which the JWT must not be accepted.',
    isTimestamp: true,
  },
  {
    claim: 'nbf',
    name: 'Not Before',
    rfc: 'RFC 7519 §4.1.5',
    description: 'NumericDate before which the JWT must not be accepted.',
    isTimestamp: true,
  },
  {
    claim: 'iat',
    name: 'Issued At',
    rfc: 'RFC 7519 §4.1.6',
    description: 'NumericDate indicating when the JWT was issued.',
    isTimestamp: true,
  },
  {
    claim: 'jti',
    name: 'JWT ID',
    rfc: 'RFC 7519 §4.1.7',
    description: 'Unique identifier for the JWT, used to prevent token replay.',
  },
  {
    claim: 'auth_time',
    name: 'Authentication Time',
    rfc: 'OpenID Connect Core',
    description: 'NumericDate when the end-user authentication occurred.',
    isTimestamp: true,
  },
  {
    claim: 'scope',
    name: 'OAuth Scope',
    rfc: 'RFC 8693',
    description: 'Space-separated list of OAuth 2.0 scopes granted to the token.',
  },
  {
    claim: 'azp',
    name: 'Authorized Party',
    rfc: 'OpenID Connect Core',
    description: 'Client ID of the party to which the ID Token was issued.',
  },
];

export const REGISTERED_CLAIM_MAP: Record<string, RegisteredClaimInfo> = REGISTERED_CLAIMS.reduce(
  (acc, item) => {
    acc[item.claim] = item;
    return acc;
  },
  {} as Record<string, RegisteredClaimInfo>,
);

function pemToArrayBuffer(pem: string): ArrayBuffer {
  const trimmed = pem.trim();
  const base64 = trimmed
    .replace(/-----BEGIN [A-Z0-9 ]+-----/g, '')
    .replace(/-----END [A-Z0-9 ]+-----/g, '')
    .replace(/\s+/g, '');
  if (!base64) {
    throw new Error('PEM key body is empty.');
  }
  const bytes = base64ToBytes(base64);
  return bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) as ArrayBuffer;
}

export function arrayBufferToPem(buffer: ArrayBuffer, label: 'PUBLIC KEY' | 'PRIVATE KEY'): string {
  const b64 = bytesToBase64(new Uint8Array(buffer));
  const lines = b64.match(/.{1,64}/g) ?? [];
  return `-----BEGIN ${label}-----\n${lines.join('\n')}\n-----END ${label}-----`;
}

function getWebCryptoImportAlgorithm(spec: AlgorithmSpec): HmacImportParams | RsaHashedImportParams | EcKeyImportParams {
  if (spec.family === 'HMAC') {
    return { name: 'HMAC', hash: { name: spec.hash } };
  }
  if (spec.family === 'RSA') {
    return { name: 'RSASSA-PKCS1-v1_5', hash: { name: spec.hash } };
  }
  if (spec.family === 'RSA-PSS') {
    return { name: 'RSA-PSS', hash: { name: spec.hash } };
  }
  return { name: 'ECDSA', namedCurve: spec.namedCurve! };
}

function getWebCryptoSignAlgorithm(spec: AlgorithmSpec): AlgorithmIdentifier | RsaPssParams | EcdsaParams {
  if (spec.family === 'HMAC') {
    return { name: 'HMAC' };
  }
  if (spec.family === 'RSA') {
    return { name: 'RSASSA-PKCS1-v1_5' };
  }
  if (spec.family === 'RSA-PSS') {
    return { name: 'RSA-PSS', saltLength: spec.saltLength! };
  }
  return { name: 'ECDSA', hash: { name: spec.hash } };
}

function tryParseJwk(input: string): JsonWebKey | null {
  const trimmed = input.trim();
  if (!trimmed.startsWith('{')) return null;
  try {
    const parsed = JSON.parse(trimmed);
    if (parsed && typeof parsed === 'object' && typeof parsed.kty === 'string') {
      return parsed as JsonWebKey;
    }
    if (parsed && typeof parsed === 'object' && Array.isArray(parsed.keys) && parsed.keys.length > 0) {
      return parsed.keys[0] as JsonWebKey;
    }
  } catch {
    return null;
  }
  return null;
}

async function importHmacKey(
  secret: string,
  spec: AlgorithmSpec,
  secretIsBase64Url: boolean,
  usage: KeyUsage[],
): Promise<CryptoKey> {
  const keyBytes = secretIsBase64Url ? base64UrlToBytes(secret) : textEncoder.encode(secret);
  if (keyBytes.byteLength === 0) {
    throw new Error('Secret cannot be empty.');
  }
  const keyBuffer = keyBytes.buffer.slice(keyBytes.byteOffset, keyBytes.byteOffset + keyBytes.byteLength) as ArrayBuffer;
  return globalThis.crypto.subtle.importKey('raw', keyBuffer, getWebCryptoImportAlgorithm(spec), false, usage);
}

async function importAsymmetricKey(
  keyInput: string,
  spec: AlgorithmSpec,
  usage: 'sign' | 'verify',
): Promise<CryptoKey> {
  const trimmed = keyInput.trim();
  if (!trimmed) {
    throw new Error(usage === 'sign' ? 'Private key is empty.' : 'Public key is empty.');
  }
  const importAlg = getWebCryptoImportAlgorithm(spec);
  const jwk = tryParseJwk(trimmed);
  if (jwk) {
    const sanitizedJwk: JsonWebKey = { ...jwk };
    if (usage === 'verify') {
      delete sanitizedJwk.d;
      delete sanitizedJwk.p;
      delete sanitizedJwk.q;
      delete sanitizedJwk.dp;
      delete sanitizedJwk.dq;
      delete sanitizedJwk.qi;
      delete sanitizedJwk.oth;
    }
    delete sanitizedJwk.key_ops;
    delete sanitizedJwk.alg;
    return globalThis.crypto.subtle.importKey('jwk', sanitizedJwk, importAlg, false, [usage]);
  }

  const format = usage === 'sign' ? 'pkcs8' : 'spki';
  const der = pemToArrayBuffer(trimmed);
  return globalThis.crypto.subtle.importKey(format, der, importAlg, false, [usage]);
}

export interface SignJwtOptions {
  header: Record<string, unknown>;
  payload: Record<string, unknown>;
  secret?: string;
  secretIsBase64Url?: boolean;
  privateKey?: string;
}

export async function signJwt(options: SignJwtOptions): Promise<string> {
  const algRaw = options.header.alg;
  if (!isSupportedAlgorithm(algRaw)) {
    throw new Error(`Unsupported signing algorithm: ${String(algRaw ?? 'missing')}`);
  }
  const spec = ALGORITHM_MAP[algRaw];
  const encodedHeader = utf8ToBase64Url(JSON.stringify(options.header));
  const encodedPayload = utf8ToBase64Url(JSON.stringify(options.payload));
  const signingInput = `${encodedHeader}.${encodedPayload}`;
  const data = textEncoder.encode(signingInput);

  let cryptoKey: CryptoKey;
  if (spec.asymmetric) {
    cryptoKey = await importAsymmetricKey(options.privateKey ?? '', spec, 'sign');
  } else {
    cryptoKey = await importHmacKey(options.secret ?? '', spec, Boolean(options.secretIsBase64Url), ['sign']);
  }

  const signatureBuffer = await globalThis.crypto.subtle.sign(getWebCryptoSignAlgorithm(spec), cryptoKey, data);
  const encodedSignature = bytesToBase64Url(new Uint8Array(signatureBuffer));
  return `${signingInput}.${encodedSignature}`;
}

export type VerificationState = 'verified' | 'invalid' | 'unverified' | 'malformed' | 'unsupported';

export interface VerifyJwtResult {
  state: VerificationState;
  message: string;
  algorithm: string | null;
}

export interface VerifyJwtOptions {
  token: string;
  secret?: string;
  secretIsBase64Url?: boolean;
  publicKey?: string;
}

export async function verifyJwt(options: VerifyJwtOptions): Promise<VerifyJwtResult> {
  const parsed = parseJwt(options.token);
  if (!parsed.isValidStructure) {
    return {
      state: 'malformed',
      message: parsed.errors[0] ?? 'Malformed JWT structure.',
      algorithm: parsed.alg,
    };
  }

  if (parsed.isUnsecuredAlgNone) {
    return {
      state: 'unsupported',
      message: 'Unsecured token (alg: none) cannot be cryptographically verified.',
      algorithm: 'none',
    };
  }

  if (!parsed.alg || !isSupportedAlgorithm(parsed.alg)) {
    return {
      state: 'unsupported',
      message: `Algorithm "${parsed.alg ?? 'unknown'}" is not supported.`,
      algorithm: parsed.alg,
    };
  }

  if (!parsed.signatureSegment) {
    return {
      state: 'invalid',
      message: 'Missing signature segment.',
      algorithm: parsed.alg,
    };
  }

  const spec = ALGORITHM_MAP[parsed.alg];

  if (!spec.asymmetric && !(options.secret ?? '').trim()) {
    return {
      state: 'unverified',
      message: 'Enter a shared secret to verify the HMAC signature.',
      algorithm: parsed.alg,
    };
  }

  if (spec.asymmetric && !(options.publicKey ?? '').trim()) {
    return {
      state: 'unverified',
      message: `Provide a ${spec.family} public key (PEM or JWK) to verify the signature.`,
      algorithm: parsed.alg,
    };
  }

  try {
    const signatureBytes = base64UrlToBytes(parsed.signatureSegment);
    const sigBuffer = signatureBytes.buffer.slice(
      signatureBytes.byteOffset,
      signatureBytes.byteOffset + signatureBytes.byteLength,
    ) as ArrayBuffer;
    const signingInput = textEncoder.encode(`${parsed.headerSegment}.${parsed.payloadSegment}`);

    let cryptoKey: CryptoKey;
    if (spec.asymmetric) {
      cryptoKey = await importAsymmetricKey(options.publicKey ?? '', spec, 'verify');
    } else {
      cryptoKey = await importHmacKey(options.secret ?? '', spec, Boolean(options.secretIsBase64Url), ['verify']);
    }

    const valid = await globalThis.crypto.subtle.verify(
      getWebCryptoSignAlgorithm(spec),
      cryptoKey,
      sigBuffer,
      signingInput,
    );

    return valid
      ? {
          state: 'verified',
          message: `Valid ${parsed.alg} signature verified locally with the provided ${spec.asymmetric ? 'public key' : 'secret'}.`,
          algorithm: parsed.alg,
        }
      : {
          state: 'invalid',
          message: 'Invalid Signature — token payload, header, or key does not match.',
          algorithm: parsed.alg,
        };
  } catch (err) {
    const reason = err instanceof Error ? err.message : 'Key format mismatch';
    return {
      state: 'invalid',
      message: `Verification failed: ${reason}`,
      algorithm: parsed.alg,
    };
  }
}

export async function computeJwkThumbprint(jwk: JsonWebKey): Promise<string> {
  let canonical: Record<string, string>;
  if (jwk.kty === 'RSA') {
    canonical = { e: jwk.e ?? '', kty: 'RSA', n: jwk.n ?? '' };
  } else if (jwk.kty === 'EC') {
    canonical = { crv: jwk.crv ?? '', kty: 'EC', x: jwk.x ?? '', y: jwk.y ?? '' };
  } else if (jwk.kty === 'oct') {
    canonical = { k: jwk.k ?? '', kty: 'oct' };
  } else {
    throw new Error(`Unsupported JWK kty: ${String(jwk.kty)}`);
  }
  const digest = await globalThis.crypto.subtle.digest('SHA-256', textEncoder.encode(JSON.stringify(canonical)));
  return bytesToBase64Url(new Uint8Array(digest));
}

export interface GeneratedKeyPairResult {
  algorithm: JwtAlgorithm;
  publicPem: string;
  privatePem: string;
  publicJwk: JsonWebKey & { kid: string; use: string; alg: JwtAlgorithm };
  privateJwk: JsonWebKey & { kid: string; use: string; alg: JwtAlgorithm };
  kid: string;
}

export async function generateAsymmetricKeyPair(
  alg: JwtAlgorithm,
  rsaModulusLength: 2048 | 4096 = 2048,
): Promise<GeneratedKeyPairResult> {
  const spec = ALGORITHM_MAP[alg];
  if (!spec || !spec.asymmetric) {
    throw new Error(`${alg} is not an asymmetric algorithm.`);
  }

  let keyGenParams: RsaHashedKeyGenParams | EcKeyGenParams;
  if (spec.family === 'RSA' || spec.family === 'RSA-PSS') {
    keyGenParams = {
      name: spec.family === 'RSA' ? 'RSASSA-PKCS1-v1_5' : 'RSA-PSS',
      modulusLength: rsaModulusLength,
      publicExponent: new Uint8Array([0x01, 0x00, 0x01]),
      hash: { name: spec.hash },
    };
  } else {
    keyGenParams = {
      name: 'ECDSA',
      namedCurve: spec.namedCurve!,
    };
  }

  const keyPair = await globalThis.crypto.subtle.generateKey(keyGenParams, true, ['sign', 'verify']);
  const [spkiBuf, pkcs8Buf, rawPublicJwk, rawPrivateJwk] = await Promise.all([
    globalThis.crypto.subtle.exportKey('spki', keyPair.publicKey),
    globalThis.crypto.subtle.exportKey('pkcs8', keyPair.privateKey),
    globalThis.crypto.subtle.exportKey('jwk', keyPair.publicKey),
    globalThis.crypto.subtle.exportKey('jwk', keyPair.privateKey),
  ]);

  const kid = await computeJwkThumbprint(rawPublicJwk);

  const publicJwk = {
    ...rawPublicJwk,
    kid,
    use: 'sig',
    alg,
  };
  delete publicJwk.key_ops;
  delete publicJwk.ext;

  const privateJwk = {
    ...rawPrivateJwk,
    kid,
    use: 'sig',
    alg,
  };
  delete privateJwk.key_ops;
  delete privateJwk.ext;

  return {
    algorithm: alg,
    publicPem: arrayBufferToPem(spkiBuf, 'PUBLIC KEY'),
    privatePem: arrayBufferToPem(pkcs8Buf, 'PRIVATE KEY'),
    publicJwk,
    privateJwk,
    kid,
  };
}

export function generateRandomSecret(byteLength: number = 32): string {
  const bytes = new Uint8Array(byteLength);
  globalThis.crypto.getRandomValues(bytes);
  return bytesToBase64Url(bytes);
}

export interface JwksEntry {
  kid: string;
  kty: string;
  alg?: string;
  use?: string;
  crv?: string;
  raw: JsonWebKey;
}

export function parseJwksJson(input: string): { keys: JwksEntry[]; error: string | null } {
  const trimmed = input.trim();
  if (!trimmed) {
    return { keys: [], error: null };
  }
  try {
    const parsed = JSON.parse(trimmed);
    const list: unknown[] = Array.isArray(parsed?.keys)
      ? parsed.keys
      : parsed && typeof parsed === 'object' && typeof parsed.kty === 'string'
        ? [parsed]
        : [];
    if (list.length === 0) {
      return { keys: [], error: 'JSON must be a JWKS object with a "keys" array or a single JWK object.' };
    }
    const keys: JwksEntry[] = list
      .filter((k): k is JsonWebKey => Boolean(k && typeof k === 'object' && 'kty' in k))
      .map((k, idx) => ({
        kid: typeof (k as Record<string, unknown>).kid === 'string' ? String((k as Record<string, unknown>).kid) : `key-${idx + 1}`,
        kty: String(k.kty ?? 'unknown'),
        alg: typeof k.alg === 'string' ? k.alg : undefined,
        use: typeof k.use === 'string' ? k.use : undefined,
        crv: typeof k.crv === 'string' ? k.crv : undefined,
        raw: k,
      }));
    return { keys, error: null };
  } catch {
    return { keys: [], error: 'Invalid JSON syntax.' };
  }
}

export const DEFAULT_HS256_SECRET = 'your-256-bit-secret';
export const DEFAULT_HS256_HEADER: Record<string, unknown> = {
  alg: 'HS256',
  typ: 'JWT',
};
export const DEFAULT_HS256_PAYLOAD: Record<string, unknown> = {
  sub: '1234567890',
  name: 'Jane Doe',
  role: 'engineer',
  iat: 1735689600,
  exp: 1924905600,
};
export const DEFAULT_HS256_TOKEN =
  'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkphbmUgRG9lIiwicm9sZSI6ImVuZ2luZWVyIiwiaWF0IjoxNzM1Njg5NjAwLCJleHAiOjE5MjQ5MDU2MDB9.hL-Pde2RMJaGK98t2mYkteiFotTJJe_e5cJjwr2mtyY';

