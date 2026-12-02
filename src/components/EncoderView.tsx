import React, { useEffect, useState } from 'react';
import {
  ArrowRight,
  Check,
  Copy,
  KeyRound,
  Plus,
  RefreshCw,
  Trash2,
} from 'lucide-react';
import {
  ALGORITHM_MAP,
  DEFAULT_HS256_SECRET,
  generateAsymmetricKeyPair,
  generateRandomSecret,
  isAsymmetricAlgorithm,
  JwtAlgorithm,
  signJwt,
  SUPPORTED_ALGORITHMS,
} from '../utils/jwt';

interface CustomClaim {
  id: string;
  key: string;
  type: 'string' | 'number' | 'boolean' | 'json';
  value: string;
}

export interface TransferToDebuggerPayload {
  token: string;
  algorithm: JwtAlgorithm;
  secret?: string;
  secretIsBase64Url?: boolean;
  publicKey?: string;
  privateKey?: string;
}

interface EncoderViewProps {
  onOpenInDebugger: (payload: TransferToDebuggerPayload) => void;
}

const EXPIRY_OPTIONS: Array<{ label: string; seconds: number | null }> = [
  { label: '15 min', seconds: 900 },
  { label: '1 hour', seconds: 3600 },
  { label: '24 hours', seconds: 86400 },
  { label: '7 days', seconds: 604800 },
  { label: 'No expiry', seconds: null },
];

export const EncoderView: React.FC<EncoderViewProps> = ({ onOpenInDebugger }) => {
  const [algorithm, setAlgorithm] = useState<JwtAlgorithm>('HS256');
  const [iss, setIss] = useState('https://auth.local.dev');
  const [sub, setSub] = useState('usr_01J9X4K8');
  const [aud, setAud] = useState('api.local.dev');
  const [jti, setJti] = useState('');
  const [kid, setKid] = useState('');
  const [includeIat, setIncludeIat] = useState(true);
  const [expirySeconds, setExpirySeconds] = useState<number | null>(3600);
  const [customClaims, setCustomClaims] = useState<CustomClaim[]>([
    { id: 'c1', key: 'name', type: 'string', value: 'Jane Doe' },
    { id: 'c2', key: 'role', type: 'string', value: 'admin' },
    { id: 'c3', key: 'permissions', type: 'json', value: '["read","write"]' },
  ]);

  const [secret, setSecret] = useState(DEFAULT_HS256_SECRET);
  const [secretIsBase64Url, setSecretIsBase64Url] = useState(false);
  const [publicKey, setPublicKey] = useState('');
  const [privateKey, setPrivateKey] = useState('');
  const [isGeneratingKey, setIsGeneratingKey] = useState(false);

  const [encodedToken, setEncodedToken] = useState('');
  const [signError, setSignError] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);
  const [timestampTick, setTimestampTick] = useState(() => Math.floor(Date.now() / 1000));

  const asymmetric = isAsymmetricAlgorithm(algorithm);

  const buildHeaderAndPayload = () => {
    const header: Record<string, unknown> = { alg: algorithm, typ: 'JWT' };
    if (kid.trim()) header.kid = kid.trim();

    const payload: Record<string, unknown> = {};
    if (iss.trim()) payload.iss = iss.trim();
    if (sub.trim()) payload.sub = sub.trim();
    if (aud.trim()) payload.aud = aud.trim();
    if (jti.trim()) payload.jti = jti.trim();
    if (includeIat) payload.iat = timestampTick;
    if (expirySeconds !== null) payload.exp = timestampTick + expirySeconds;

    for (const claim of customClaims) {
      const k = claim.key.trim();
      if (!k) continue;
      if (claim.type === 'string') {
        payload[k] = claim.value;
      } else if (claim.type === 'number') {
        const parsed = Number(claim.value);
        if (Number.isNaN(parsed)) {
          throw new Error(`Custom claim "${k}" must be a valid number.`);
        }
        payload[k] = parsed;
      } else if (claim.type === 'boolean') {
        payload[k] = claim.value.trim().toLowerCase() === 'true';
      } else {
        try {
          payload[k] = JSON.parse(claim.value);
        } catch {
          throw new Error(`Custom claim "${k}" contains invalid JSON.`);
        }
      }
    }
    return { header, payload };
  };

  useEffect(() => {
    let cancelled = false;
    async function signCurrent() {
      try {
        const { header, payload } = buildHeaderAndPayload();
        if (asymmetric && !privateKey.trim()) {
          setEncodedToken('');
          setSignError(`Generate or paste a ${ALGORITHM_MAP[algorithm].family} private key to sign.`);
          return;
        }
        if (!asymmetric && !secret.trim()) {
          setEncodedToken('');
          setSignError('Enter a shared secret to sign this token.');
          return;
        }
        const jwt = await signJwt({
          header,
          payload,
          secret,
          secretIsBase64Url,
          privateKey,
        });
        if (!cancelled) {
          setEncodedToken(jwt);
          setSignError(null);
        }
      } catch (err) {
        if (!cancelled) {
          setEncodedToken('');
          setSignError(err instanceof Error ? err.message : 'Unable to sign token.');
        }
      }
    }
    signCurrent();
    return () => {
      cancelled = true;
    };
  }, [
    algorithm,
    iss,
    sub,
    aud,
    jti,
    kid,
    includeIat,
    expirySeconds,
    customClaims,
    secret,
    secretIsBase64Url,
    privateKey,
    timestampTick,
    asymmetric,
  ]);

  const handleGenerateAsymmetric = async () => {
    setIsGeneratingKey(true);
    try {
      const generated = await generateAsymmetricKeyPair(algorithm, 2048);
      setPublicKey(generated.publicPem);
      setPrivateKey(generated.privatePem);
      setKid(generated.kid);
    } finally {
      setIsGeneratingKey(false);
    }
  };

  const handleAddClaim = () => {
    setCustomClaims((prev) => [
      ...prev,
      { id: `c_${Date.now()}_${prev.length}`, key: '', type: 'string', value: '' },
    ]);
  };

  const handleUpdateClaim = (id: string, patch: Partial<CustomClaim>) => {
    setCustomClaims((prev) =>
      prev.map((item) => (item.id === id ? { ...item, ...patch } : item)),
    );
  };

  const handleRemoveClaim = (id: string) => {
    setCustomClaims((prev) => prev.filter((item) => item.id !== id));
  };

  const handleCopy = async () => {
    if (!encodedToken) return;
    try {
      await navigator.clipboard.writeText(encodedToken);
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
    } catch {
      // ignore
    }
  };

  const tokenParts = encodedToken ? encodedToken.split('.') : [];

  return (
    <div className="space-y-6">
      <div className="pb-4 border-b border-slate-200 dark:border-slate-800 flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-xl font-bold tracking-tight text-slate-900 dark:text-slate-50">
            Token Encoder
          </h1>
          <p className="text-sm text-slate-600 dark:text-slate-400 mt-1">
            Compose standard and custom claims and sign locally with Web Crypto.
          </p>
        </div>
        <button
          type="button"
          onClick={() => setTimestampTick(Math.floor(Date.now() / 1000))}
          className="inline-flex items-center gap-1.5 h-9 px-3 text-xs font-medium text-slate-700 dark:text-slate-300 bg-white dark:bg-[#0F172A] border border-slate-200 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800 rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
        >
          <RefreshCw className="w-3.5 h-3.5" />
          Refresh Timestamps
        </button>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        {/* Form Builder */}
        <div className="lg:col-span-7 space-y-5">
          <section className="bg-white dark:bg-[#0F172A] border border-slate-200 dark:border-slate-800 rounded-xl p-5 space-y-4">
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Header &amp; Registered Claims
            </h2>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
              <div>
                <label
                  htmlFor="encoder-alg"
                  className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5"
                >
                  Signing Algorithm
                </label>
                <select
                  id="encoder-alg"
                  value={algorithm}
                  onChange={(e) => setAlgorithm(e.target.value as JwtAlgorithm)}
                  className="w-full h-10 px-3 font-mono text-sm bg-slate-50 dark:bg-[#0B1120] text-slate-900 dark:text-slate-100 border border-slate-300 dark:border-slate-700 rounded-lg focus:outline-none focus:ring-2 focus:ring-sky-500"
                >
                  {SUPPORTED_ALGORITHMS.map((s) => (
                    <option key={s.alg} value={s.alg}>
                      {s.alg} — {s.family}
                    </option>
                  ))}
                </select>
              </div>

              <div>
                <label
                  htmlFor="encoder-kid"
                  className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5"
                >
                  Key ID (kid, optional)
                </label>
                <input
                  id="encoder-kid"
                  type="text"
                  value={kid}
                  onChange={(e) => setKid(e.target.value)}
                  placeholder="key-2026-01"
                  className="w-full h-10 px-3 font-mono text-sm bg-slate-50 dark:bg-[#0B1120] text-slate-900 dark:text-slate-100 border border-slate-300 dark:border-slate-700 rounded-lg focus:outline-none focus:ring-2 focus:ring-sky-500"
                />
              </div>

              <div>
                <label
                  htmlFor="encoder-iss"
                  className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5"
                >
                  Issuer (iss)
                </label>
                <input
                  id="encoder-iss"
                  type="text"
                  value={iss}
                  onChange={(e) => setIss(e.target.value)}
                  className="w-full h-10 px-3 font-mono text-sm bg-slate-50 dark:bg-[#0B1120] text-slate-900 dark:text-slate-100 border border-slate-300 dark:border-slate-700 rounded-lg focus:outline-none focus:ring-2 focus:ring-sky-500"
                />
              </div>

              <div>
                <label
                  htmlFor="encoder-sub"
                  className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5"
                >
                  Subject (sub)
                </label>
                <input
                  id="encoder-sub"
                  type="text"
                  value={sub}
                  onChange={(e) => setSub(e.target.value)}
                  className="w-full h-10 px-3 font-mono text-sm bg-slate-50 dark:bg-[#0B1120] text-slate-900 dark:text-slate-100 border border-slate-300 dark:border-slate-700 rounded-lg focus:outline-none focus:ring-2 focus:ring-sky-500"
                />
              </div>

              <div>
                <label
                  htmlFor="encoder-aud"
                  className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5"
                >
                  Audience (aud)
                </label>
                <input
                  id="encoder-aud"
                  type="text"
                  value={aud}
                  onChange={(e) => setAud(e.target.value)}
                  className="w-full h-10 px-3 font-mono text-sm bg-slate-50 dark:bg-[#0B1120] text-slate-900 dark:text-slate-100 border border-slate-300 dark:border-slate-700 rounded-lg focus:outline-none focus:ring-2 focus:ring-sky-500"
                />
              </div>

              <div>
                <label
                  htmlFor="encoder-jti"
                  className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5"
                >
                  JWT ID (jti, optional)
                </label>
                <input
                  id="encoder-jti"
                  type="text"
                  value={jti}
                  onChange={(e) => setJti(e.target.value)}
                  placeholder="tok_98234a"
                  className="w-full h-10 px-3 font-mono text-sm bg-slate-50 dark:bg-[#0B1120] text-slate-900 dark:text-slate-100 border border-slate-300 dark:border-slate-700 rounded-lg focus:outline-none focus:ring-2 focus:ring-sky-500"
                />
              </div>
            </div>

            <div className="pt-2 border-t border-slate-100 dark:border-slate-800 flex flex-wrap items-center justify-between gap-4">
              <label className="inline-flex items-center gap-2 text-xs font-medium text-slate-700 dark:text-slate-300 cursor-pointer">
                <input
                  type="checkbox"
                  checked={includeIat}
                  onChange={(e) => setIncludeIat(e.target.checked)}
                  className="w-4 h-4 rounded border-slate-300 dark:border-slate-600 text-sky-600 focus:ring-sky-500"
                />
                Include Issued At (iat)
              </label>

              <div className="flex flex-wrap items-center gap-1.5">
                <span className="text-xs font-medium text-slate-500 dark:text-slate-400 mr-1">
                  Expires in
                </span>
                <div className="flex items-center gap-1 p-1 bg-slate-100 dark:bg-slate-800 rounded-lg">
                  {EXPIRY_OPTIONS.map((opt) => (
                    <button
                      key={opt.label}
                      type="button"
                      onClick={() => setExpirySeconds(opt.seconds)}
                      className={`px-2.5 py-1 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                        expirySeconds === opt.seconds
                          ? 'bg-white dark:bg-slate-700 text-slate-900 dark:text-white shadow-xs'
                          : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                      }`}
                    >
                      {opt.label}
                    </button>
                  ))}
                </div>
              </div>
            </div>
          </section>

          <section className="bg-white dark:bg-[#0F172A] border border-slate-200 dark:border-slate-800 rounded-xl p-5 space-y-4">
            <div className="flex items-center justify-between gap-3">
              <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Custom Claims
              </h2>
              <button
                type="button"
                onClick={handleAddClaim}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 bg-slate-100 dark:bg-slate-800 hover:bg-slate-200 dark:hover:bg-slate-700 rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                <Plus className="w-3.5 h-3.5" />
                Add Claim
              </button>
            </div>

            {customClaims.length === 0 ? (
              <p className="text-xs text-slate-500 dark:text-slate-400">
                No custom claims added. Click &quot;Add Claim&quot; to attach application-specific attributes.
              </p>
            ) : (
              <div className="space-y-2.5">
                {customClaims.map((claim, idx) => (
                  <div
                    key={claim.id}
                    className="grid grid-cols-12 gap-2 items-center"
                  >
                    <input
                      type="text"
                      aria-label={`Custom claim ${idx + 1} key`}
                      value={claim.key}
                      onChange={(e) => handleUpdateClaim(claim.id, { key: e.target.value })}
                      placeholder="claim_key"
                      className="col-span-4 h-9 px-2.5 font-mono text-xs bg-slate-50 dark:bg-[#0B1120] text-slate-900 dark:text-slate-100 border border-slate-300 dark:border-slate-700 rounded-lg focus:outline-none focus:ring-2 focus:ring-sky-500"
                    />
                    <select
                      aria-label={`Custom claim ${idx + 1} type`}
                      value={claim.type}
                      onChange={(e) =>
                        handleUpdateClaim(claim.id, {
                          type: e.target.value as CustomClaim['type'],
                        })
                      }
                      className="col-span-3 h-9 px-2 text-xs bg-slate-50 dark:bg-[#0B1120] text-slate-800 dark:text-slate-200 border border-slate-300 dark:border-slate-700 rounded-lg focus:outline-none focus:ring-2 focus:ring-sky-500"
                    >
                      <option value="string">String</option>
                      <option value="number">Number</option>
                      <option value="boolean">Boolean</option>
                      <option value="json">JSON</option>
                    </select>
                    <input
                      type="text"
                      aria-label={`Custom claim ${idx + 1} value`}
                      value={claim.value}
                      onChange={(e) => handleUpdateClaim(claim.id, { value: e.target.value })}
                      placeholder={claim.type === 'json' ? '["a","b"]' : 'value'}
                      className="col-span-4 h-9 px-2.5 font-mono text-xs bg-slate-50 dark:bg-[#0B1120] text-slate-900 dark:text-slate-100 border border-slate-300 dark:border-slate-700 rounded-lg focus:outline-none focus:ring-2 focus:ring-sky-500"
                    />
                    <div className="col-span-1 flex justify-end">
                      <button
                        type="button"
                        onClick={() => handleRemoveClaim(claim.id)}
                        aria-label={`Remove claim ${claim.key || idx + 1}`}
                        className="p-2 text-slate-400 hover:text-rose-600 dark:hover:text-rose-400 rounded-md transition-colors cursor-pointer"
                      >
                        <Trash2 className="w-4 h-4" />
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </section>

          <section className="bg-white dark:bg-[#0F172A] border border-slate-200 dark:border-slate-800 rounded-xl p-5 space-y-4">
            <div className="flex items-center justify-between gap-3">
              <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Signing Key
              </h2>
              {asymmetric ? (
                <button
                  type="button"
                  onClick={handleGenerateAsymmetric}
                  disabled={isGeneratingKey}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-sky-700 dark:text-sky-300 bg-sky-50 dark:bg-sky-950/60 hover:bg-sky-100 dark:hover:bg-sky-900/60 border border-sky-200 dark:border-sky-800 rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                >
                  <KeyRound className="w-3.5 h-3.5" />
                  {isGeneratingKey ? 'Generating...' : `Generate ${algorithm} Key Pair`}
                </button>
              ) : (
                <button
                  type="button"
                  onClick={() => {
                    setSecret(generateRandomSecret(32));
                    setSecretIsBase64Url(true);
                  }}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 bg-slate-100 dark:bg-slate-800 hover:bg-slate-200 dark:hover:bg-slate-700 rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                >
                  <RefreshCw className="w-3.5 h-3.5" />
                  Generate 256-bit Secret
                </button>
              )}
            </div>

            {!asymmetric ? (
              <div className="space-y-3">
                <input
                  type="text"
                  aria-label="Encoder HMAC Secret"
                  value={secret}
                  onChange={(e) => setSecret(e.target.value)}
                  className="w-full h-10 px-3.5 font-mono text-sm bg-slate-50 dark:bg-[#0B1120] text-slate-900 dark:text-slate-100 border border-slate-300 dark:border-slate-700 rounded-lg focus:outline-none focus:ring-2 focus:ring-sky-500"
                />
                <label className="inline-flex items-center gap-2 text-xs text-slate-700 dark:text-slate-300 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={secretIsBase64Url}
                    onChange={(e) => setSecretIsBase64Url(e.target.checked)}
                    className="w-4 h-4 rounded border-slate-300 dark:border-slate-600 text-sky-600 focus:ring-sky-500"
                  />
                  Secret is Base64URL encoded
                </label>
              </div>
            ) : (
              <div className="space-y-3">
                <div>
                  <label
                    htmlFor="encoder-private-key"
                    className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5"
                  >
                    Private Key (PEM PKCS#8 or JWK)
                  </label>
                  <textarea
                    id="encoder-private-key"
                    value={privateKey}
                    onChange={(e) => setPrivateKey(e.target.value)}
                    rows={5}
                    placeholder="Click 'Generate Key Pair' above or paste a PKCS#8 PEM private key"
                    className="w-full p-3 font-mono text-xs bg-slate-50 dark:bg-[#0B1120] text-slate-800 dark:text-slate-200 border border-slate-300 dark:border-slate-700 rounded-lg resize-y focus:outline-none focus:ring-2 focus:ring-sky-500"
                  />
                </div>
              </div>
            )}
          </section>
        </div>

        {/* Live Encoded Output */}
        <div className="lg:col-span-5 lg:sticky lg:top-6 space-y-4">
          <section className="bg-white dark:bg-[#0F172A] border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
            <div className="px-4 py-3 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between gap-3">
              <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Signed JWT Output
              </h2>
              <button
                type="button"
                onClick={handleCopy}
                disabled={!encodedToken}
                className="inline-flex items-center gap-1.5 px-2.5 py-1 text-xs font-medium text-slate-600 hover:text-slate-900 dark:text-slate-300 dark:hover:text-white hover:bg-slate-100 dark:hover:bg-slate-800 rounded-md transition-colors disabled:opacity-40 whitespace-nowrap shrink-0 cursor-pointer"
              >
                {copied ? (
                  <>
                    <Check className="w-3.5 h-3.5 text-emerald-600 dark:text-emerald-400" />
                    Copied
                  </>
                ) : (
                  <>
                    <Copy className="w-3.5 h-3.5" />
                    Copy Token
                  </>
                )}
              </button>
            </div>

            <div className="p-4 min-h-[240px] bg-white dark:bg-[#0B1120] font-mono text-sm leading-relaxed break-all">
              {signError ? (
                <p className="text-xs font-sans text-rose-600 dark:text-rose-400">
                  {signError}
                </p>
              ) : tokenParts.length === 3 ? (
                <div>
                  <span className="text-rose-600 dark:text-rose-400">{tokenParts[0]}</span>
                  <span className="text-slate-400">.</span>
                  <span className="text-violet-600 dark:text-violet-400">{tokenParts[1]}</span>
                  <span className="text-slate-400">.</span>
                  <span className="text-sky-600 dark:text-sky-400">{tokenParts[2]}</span>
                </div>
              ) : (
                <p className="text-xs font-sans text-slate-400">Signing token...</p>
              )}
            </div>

            <div className="px-4 py-3 border-t border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-900/40 flex items-center justify-between gap-3">
              <span className="text-xs font-mono text-slate-500 dark:text-slate-400">
                {encodedToken ? `${encodedToken.length} chars · ${algorithm}` : 'Waiting for key'}
              </span>
              <button
                type="button"
                disabled={!encodedToken}
                onClick={() =>
                  onOpenInDebugger({
                    token: encodedToken,
                    algorithm,
                    secret: asymmetric ? undefined : secret,
                    secretIsBase64Url: asymmetric ? undefined : secretIsBase64Url,
                    publicKey: asymmetric ? publicKey : undefined,
                    privateKey: asymmetric ? privateKey : undefined,
                  })
                }
                className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold text-white bg-slate-900 hover:bg-slate-800 dark:bg-sky-500 dark:hover:bg-sky-400 dark:text-slate-950 rounded-lg transition-colors disabled:opacity-40 whitespace-nowrap shrink-0 cursor-pointer"
              >
                Open in Debugger
                <ArrowRight className="w-3.5 h-3.5" />
              </button>
            </div>
          </section>
        </div>
      </div>
    </div>
  );
};
