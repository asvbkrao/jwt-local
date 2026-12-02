import test from 'node:test';
import assert from 'node:assert/strict';
import {
  base64UrlToUtf8,
  utf8ToBase64Url,
  parseJwt,
  signJwt,
  verifyJwt,
  generateAsymmetricKeyPair,
  generateRandomSecret,
  inspectTemporalClaims,
  parseJwksJson,
  computeJwkThumbprint,
  DEFAULT_HS256_HEADER,
  DEFAULT_HS256_PAYLOAD,
  DEFAULT_HS256_SECRET,
  DEFAULT_HS256_TOKEN,
} from './jwt';

test('Base64URL UTF-8 round-trip handles ASCII and Unicode characters', () => {
  const samples = [
    '{"alg":"HS256","typ":"JWT"}',
    'Hello, 世界 — café & rocket 🚀',
    '',
    'a',
    'ab',
    'abc',
  ];
  for (const sample of samples) {
    const encoded = utf8ToBase64Url(sample);
    assert.equal(encoded.includes('+'), false);
    assert.equal(encoded.includes('/'), false);
    assert.equal(encoded.includes('='), false);
    assert.equal(base64UrlToUtf8(encoded), sample);
  }
});

test('HMAC HS256, HS384, HS512 sign and verify round-trip', async () => {
  for (const alg of ['HS256', 'HS384', 'HS512'] as const) {
    const token = await signJwt({
      header: { alg, typ: 'JWT' },
      payload: DEFAULT_HS256_PAYLOAD,
      secret: DEFAULT_HS256_SECRET,
    });
    const parsed = parseJwt(token);
    assert.equal(parsed.isValidStructure, true);
    assert.equal(parsed.alg, alg);
    assert.equal(parsed.payload?.name, 'Jane Doe');

    const ok = await verifyJwt({ token, secret: DEFAULT_HS256_SECRET });
    assert.equal(ok.state, 'verified');

    const badSecret = await verifyJwt({ token, secret: 'wrong-secret' });
    assert.equal(badSecret.state, 'invalid');

    const emptySecret = await verifyJwt({ token, secret: '' });
    assert.equal(emptySecret.state, 'unverified');
  }
});

test('HMAC Base64URL-encoded secret signing and verification works', async () => {
  const b64Secret = generateRandomSecret(32);
  const token = await signJwt({
    header: DEFAULT_HS256_HEADER,
    payload: DEFAULT_HS256_PAYLOAD,
    secret: b64Secret,
    secretIsBase64Url: true,
  });

  const ok = await verifyJwt({
    token,
    secret: b64Secret,
    secretIsBase64Url: true,
  });
  assert.equal(ok.state, 'verified');

  const wrongMode = await verifyJwt({
    token,
    secret: b64Secret,
    secretIsBase64Url: false,
  });
  assert.equal(wrongMode.state, 'invalid');
});

test('Bearer prefix is automatically stripped when parsing and verifying', async () => {
  const token = await signJwt({
    header: DEFAULT_HS256_HEADER,
    payload: DEFAULT_HS256_PAYLOAD,
    secret: DEFAULT_HS256_SECRET,
  });
  const parsed = parseJwt(`Bearer ${token}`);
  assert.equal(parsed.isValidStructure, true);
  assert.equal(parsed.raw, token);

  const verified = await verifyJwt({
    token: `Bearer ${token}`,
    secret: DEFAULT_HS256_SECRET,
  });
  assert.equal(verified.state, 'verified');
});

test('Asymmetric RS256, PS256, and ES256 key generation, PEM/JWK sign & verify', async () => {
  for (const alg of ['RS256', 'PS256', 'ES256'] as const) {
    const keys = await generateAsymmetricKeyPair(alg, 2048);
    assert.match(keys.publicPem, /BEGIN PUBLIC KEY/);
    assert.match(keys.privatePem, /BEGIN PRIVATE KEY/);
    assert.ok(keys.kid.length > 20);

    const token = await signJwt({
      header: { alg, typ: 'JWT', kid: keys.kid },
      payload: { sub: 'user_42', scope: 'read:tokens' },
      privateKey: keys.privatePem,
    });

    // Verify with PEM
    const verifyPem = await verifyJwt({ token, publicKey: keys.publicPem });
    assert.equal(verifyPem.state, 'verified');

    // Verify with JWK JSON
    const verifyJwk = await verifyJwt({
      token,
      publicKey: JSON.stringify(keys.publicJwk),
    });
    assert.equal(verifyJwk.state, 'verified');

    // Tampered payload fails verification
    const parts = token.split('.');
    const tamperedPayload = utf8ToBase64Url(JSON.stringify({ sub: 'attacker', scope: 'admin' }));
    const tampered = `${parts[0]}.${tamperedPayload}.${parts[2]}`;
    const verifyTampered = await verifyJwt({ token: tampered, publicKey: keys.publicPem });
    assert.equal(verifyTampered.state, 'invalid');
  }
});

test('Malformed tokens and alg:none tokens are accurately diagnosed', async () => {
  const malformed = parseJwt('not-a-jwt');
  assert.equal(malformed.isValidStructure, false);
  assert.ok(malformed.errors.length > 0);

  const algNoneToken = `${utf8ToBase64Url(JSON.stringify({ alg: 'none', typ: 'JWT' }))}.${utf8ToBase64Url(
    JSON.stringify({ sub: '1' }),
  )}.`;
  const parsedNone = parseJwt(algNoneToken);
  assert.equal(parsedNone.isValidStructure, true);
  assert.equal(parsedNone.isUnsecuredAlgNone, true);
  assert.ok(parsedNone.warnings.length > 0);

  const verifiedNone = await verifyJwt({ token: algNoneToken, secret: 'anything' });
  assert.equal(verifiedNone.state, 'unsupported');
});

test('Temporal claims inspection detects active, expired, and not-yet-valid tokens', () => {
  const now = 1_750_000_000_000; // 1750000000 sec
  const active = inspectTemporalClaims({ iat: 1749996400, exp: 1750003600 }, now);
  assert.equal(active.expired, false);
  assert.equal(active.notYetValid, false);
  assert.match(active.expRelative ?? '', /^in /);

  const expired = inspectTemporalClaims({ exp: 1749990000 }, now);
  assert.equal(expired.expired, true);
  assert.match(expired.expRelative ?? '', /ago$/);

  const future = inspectTemporalClaims({ nbf: 1750010000 }, now);
  assert.equal(future.notYetValid, true);
});

test('JWKS parsing and JWK thumbprint computation work', async () => {
  const keys = await generateAsymmetricKeyPair('ES256');
  const thumb = await computeJwkThumbprint(keys.publicJwk);
  assert.equal(thumb, keys.kid);

  const jwks = JSON.stringify({ keys: [keys.publicJwk] });
  const parsed = parseJwksJson(jwks);
  assert.equal(parsed.error, null);
  assert.equal(parsed.keys.length, 1);
  assert.equal(parsed.keys[0].kid, keys.kid);
  assert.equal(parsed.keys[0].kty, 'EC');
});

test('Deterministic DEFAULT_HS256_TOKEN matches Web Crypto HMAC-SHA256 output', async () => {
  const signed = await signJwt({
    header: DEFAULT_HS256_HEADER,
    payload: DEFAULT_HS256_PAYLOAD,
    secret: DEFAULT_HS256_SECRET,
  });
  assert.equal(signed, DEFAULT_HS256_TOKEN);
  const res = await verifyJwt({ token: DEFAULT_HS256_TOKEN, secret: DEFAULT_HS256_SECRET });
  assert.equal(res.state, 'verified');
});
