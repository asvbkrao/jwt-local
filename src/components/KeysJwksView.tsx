import React, { useState } from 'react';
import { ArrowRight, Check, Copy, KeyRound } from 'lucide-react';
import {
  ALGORITHM_MAP,
  generateAsymmetricKeyPair,
  GeneratedKeyPairResult,
  generateRandomSecret,
  isAsymmetricAlgorithm,
  JwtAlgorithm,
  parseJwksJson,
  SUPPORTED_ALGORITHMS,
} from '../utils/jwt';

interface KeysJwksViewProps {
  onUseKeyInDebugger: (params: {
    algorithm?: JwtAlgorithm;
    secret?: string;
    secretIsBase64Url?: boolean;
    publicKey?: string;
    privateKey?: string;
  }) => void;
}

export const KeysJwksView: React.FC<KeysJwksViewProps> = ({ onUseKeyInDebugger }) => {
  const [selectedAlg, setSelectedAlg] = useState<JwtAlgorithm>('ES256');
  const [rsaBits, setRsaBits] = useState<2048 | 4096>(2048);
  const [isGenerating, setIsGenerating] = useState(false);
  const [generatedPair, setGeneratedPair] = useState<GeneratedKeyPairResult | null>(null);
  const [generatedSecret, setGeneratedSecret] = useState<string | null>(null);
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const [jwksInput, setJwksInput] = useState('');
  const parsedJwks = parseJwksJson(jwksInput);

  const spec = ALGORITHM_MAP[selectedAlg];
  const isRsa = spec.family === 'RSA' || spec.family === 'RSA-PSS';
  const asymmetric = isAsymmetricAlgorithm(selectedAlg);

  const handleGenerate = async () => {
    setIsGenerating(true);
    try {
      if (asymmetric) {
        const result = await generateAsymmetricKeyPair(selectedAlg, rsaBits);
        setGeneratedPair(result);
        setGeneratedSecret(null);
        setJwksInput(JSON.stringify({ keys: [result.publicJwk] }, null, 2));
      } else {
        const bytes = selectedAlg === 'HS512' ? 64 : selectedAlg === 'HS384' ? 48 : 32;
        setGeneratedSecret(generateRandomSecret(bytes));
        setGeneratedPair(null);
      }
    } finally {
      setIsGenerating(false);
    }
  };

  const handleCopy = async (id: string, value: string) => {
    try {
      await navigator.clipboard.writeText(value);
      setCopiedId(id);
      setTimeout(() => setCopiedId(null), 1500);
    } catch {
      // ignore
    }
  };

  return (
    <div className="space-y-8">
      <div className="pb-4 border-b border-slate-200 dark:border-slate-800">
        <h1 className="text-xl font-bold tracking-tight text-slate-900 dark:text-slate-50">
          Keys &amp; JWKS Workbench
        </h1>
        <p className="text-sm text-slate-600 dark:text-slate-400 mt-1">
          Generate RSA, ECDSA, and HMAC keys locally using Web Crypto and inspect JWKS key sets.
        </p>
      </div>

      {/* Key Generator Section */}
      <section className="bg-white dark:bg-[#0F172A] border border-slate-200 dark:border-slate-800 rounded-xl p-5 space-y-5">
        <div className="flex flex-wrap items-end justify-between gap-4">
          <div className="flex flex-wrap items-end gap-4">
            <div>
              <label
                htmlFor="keygen-alg"
                className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5"
              >
                Algorithm
              </label>
              <select
                id="keygen-alg"
                value={selectedAlg}
                onChange={(e) => setSelectedAlg(e.target.value as JwtAlgorithm)}
                className="h-10 px-3 font-mono text-sm bg-slate-50 dark:bg-[#0B1120] text-slate-900 dark:text-slate-100 border border-slate-300 dark:border-slate-700 rounded-lg focus:outline-none focus:ring-2 focus:ring-sky-500"
              >
                {SUPPORTED_ALGORITHMS.map((s) => (
                  <option key={s.alg} value={s.alg}>
                    {s.alg} ({s.description})
                  </option>
                ))}
              </select>
            </div>

            {isRsa && (
              <div>
                <span className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                  Modulus Size
                </span>
                <div className="flex items-center gap-1 p-1 bg-slate-100 dark:bg-slate-800 rounded-lg h-10">
                  {([2048, 4096] as const).map((bits) => (
                    <button
                      key={bits}
                      type="button"
                      onClick={() => setRsaBits(bits)}
                      className={`px-3 py-1 text-xs font-mono font-medium rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                        rsaBits === bits
                          ? 'bg-white dark:bg-slate-700 text-slate-900 dark:text-white shadow-xs'
                          : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                      }`}
                    >
                      {bits}-bit
                    </button>
                  ))}
                </div>
              </div>
            )}
          </div>

          <button
            type="button"
            onClick={handleGenerate}
            disabled={isGenerating}
            className="inline-flex items-center gap-2 h-10 px-4 text-sm font-semibold text-white bg-slate-900 hover:bg-slate-800 dark:bg-sky-500 dark:hover:bg-sky-400 dark:text-slate-950 rounded-lg transition-colors disabled:opacity-50 whitespace-nowrap shrink-0 cursor-pointer"
          >
            <KeyRound className="w-4 h-4" />
            {isGenerating
              ? 'Generating...'
              : asymmetric
                ? `Generate ${selectedAlg} Key Pair`
                : `Generate ${selectedAlg} Secret`}
          </button>
        </div>

        {!generatedPair && !generatedSecret && (
          <p className="text-sm text-slate-500 dark:text-slate-400 py-2 border-t border-slate-100 dark:border-slate-800">
            Select an algorithm and click generate to create fresh cryptographic key material in PEM and JWK formats.
          </p>
        )}

        {generatedSecret && (
          <div className="pt-4 border-t border-slate-200 dark:border-slate-800 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="text-xs font-medium text-slate-700 dark:text-slate-300">
                Generated Base64URL Secret ({selectedAlg})
              </span>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => handleCopy('secret', generatedSecret)}
                  className="inline-flex items-center gap-1.5 px-2.5 py-1 text-xs font-medium text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 rounded-md cursor-pointer"
                >
                  {copiedId === 'secret' ? (
                    <>
                      <Check className="w-3.5 h-3.5 text-emerald-600" />
                      Copied
                    </>
                  ) : (
                    <>
                      <Copy className="w-3.5 h-3.5" />
                      Copy Secret
                    </>
                  )}
                </button>
                <button
                  type="button"
                  onClick={() =>
                    onUseKeyInDebugger({
                      algorithm: selectedAlg,
                      secret: generatedSecret,
                      secretIsBase64Url: true,
                    })
                  }
                  className="inline-flex items-center gap-1.5 px-3 py-1 text-xs font-semibold text-sky-700 dark:text-sky-300 bg-sky-50 dark:bg-sky-950/60 hover:bg-sky-100 dark:hover:bg-sky-900/60 border border-sky-200 dark:border-sky-800 rounded-md cursor-pointer"
                >
                  Use in Debugger
                  <ArrowRight className="w-3.5 h-3.5" />
                </button>
              </div>
            </div>
            <pre className="p-3.5 rounded-lg bg-slate-50 dark:bg-[#0B1120] font-mono text-xs text-slate-800 dark:text-slate-200 break-all whitespace-pre-wrap">
              {generatedSecret}
            </pre>
          </div>
        )}
      </section>

      {generatedPair && (
        <section className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="text-xs text-slate-600 dark:text-slate-400 font-mono">
              <span>Algorithm: {generatedPair.algorithm}</span>
              <span className="mx-2" aria-hidden="true">
                ·
              </span>
              <span>kid (RFC 7638): {generatedPair.kid}</span>
            </div>
            <button
              type="button"
              onClick={() =>
                onUseKeyInDebugger({
                  algorithm: generatedPair.algorithm,
                  publicKey: generatedPair.publicPem,
                  privateKey: generatedPair.privatePem,
                })
              }
              className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold text-white bg-slate-900 hover:bg-slate-800 dark:bg-sky-500 dark:hover:bg-sky-400 dark:text-slate-950 rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              Use Key Pair in Debugger
              <ArrowRight className="w-3.5 h-3.5" />
            </button>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            {(
              [
                {
                  id: 'pub-pem',
                  label: 'Public Key (PEM SPKI)',
                  value: generatedPair.publicPem,
                },
                {
                  id: 'priv-pem',
                  label: 'Private Key (PEM PKCS#8)',
                  value: generatedPair.privatePem,
                },
                {
                  id: 'pub-jwks',
                  label: 'Public JWKS JSON',
                  value: JSON.stringify({ keys: [generatedPair.publicJwk] }, null, 2),
                },
                {
                  id: 'priv-jwk',
                  label: 'Private JWK JSON',
                  value: JSON.stringify(generatedPair.privateJwk, null, 2),
                },
              ] as const
            ).map((block) => (
              <div
                key={block.id}
                className="bg-white dark:bg-[#0F172A] border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden"
              >
                <div className="px-4 py-2.5 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between gap-2">
                  <span className="text-xs font-semibold text-slate-800 dark:text-slate-200">
                    {block.label}
                  </span>
                  <button
                    type="button"
                    onClick={() => handleCopy(block.id, block.value)}
                    className="inline-flex items-center gap-1 px-2 py-1 text-xs font-medium text-slate-600 dark:text-slate-300 hover:text-slate-900 dark:hover:text-white hover:bg-slate-100 dark:hover:bg-slate-800 rounded-md cursor-pointer"
                  >
                    {copiedId === block.id ? (
                      <>
                        <Check className="w-3 h-3 text-emerald-600" />
                        Copied
                      </>
                    ) : (
                      <>
                        <Copy className="w-3 h-3" />
                        Copy
                      </>
                    )}
                  </button>
                </div>
                <pre className="p-4 max-h-52 overflow-auto bg-white dark:bg-[#0B1120] font-mono text-xs text-slate-700 dark:text-slate-300 whitespace-pre-wrap break-all">
                  {block.value}
                </pre>
              </div>
            ))}
          </div>
        </section>
      )}

      {/* JWKS Inspector Section */}
      <section className="bg-white dark:bg-[#0F172A] border border-slate-200 dark:border-slate-800 rounded-xl p-5 space-y-4">
        <div>
          <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            JWKS / JWK Inspector
          </h2>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
            Paste a JSON Web Key Set (from <span className="font-mono">/.well-known/jwks.json</span>) to inspect keys and verify tokens in the Debugger.
          </p>
        </div>

        <textarea
          aria-label="JWKS JSON input"
          value={jwksInput}
          onChange={(e) => setJwksInput(e.target.value)}
          rows={5}
          placeholder='{"keys": [{"kty": "EC", "crv": "P-256", "kid": "...", "x": "...", "y": "..."}]}'
          spellCheck={false}
          className="w-full p-3.5 font-mono text-xs bg-slate-50 dark:bg-[#0B1120] text-slate-800 dark:text-slate-200 border border-slate-300 dark:border-slate-700 rounded-lg resize-y focus:outline-none focus:ring-2 focus:ring-sky-500"
        />

        {parsedJwks.error && (
          <p role="alert" className="text-xs text-rose-600 dark:text-rose-400">
            {parsedJwks.error}
          </p>
        )}

        {parsedJwks.keys.length > 0 && (
          <div className="overflow-x-auto border border-slate-200 dark:border-slate-800 rounded-lg">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-900/60 text-slate-500 dark:text-slate-400">
                  <th className="py-2.5 px-3 font-medium">Key ID (kid)</th>
                  <th className="py-2.5 px-3 font-medium">Type</th>
                  <th className="py-2.5 px-3 font-medium">Algorithm</th>
                  <th className="py-2.5 px-3 font-medium">Curve / Use</th>
                  <th className="py-2.5 px-3 font-medium text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
                {parsedJwks.keys.map((entry) => (
                  <tr key={entry.kid} className="hover:bg-slate-50/70 dark:hover:bg-slate-800/40">
                    <td className="py-2.5 px-3 font-mono text-slate-800 dark:text-slate-200">
                      {entry.kid}
                    </td>
                    <td className="py-2.5 px-3 font-mono text-slate-700 dark:text-slate-300">
                      {entry.kty}
                    </td>
                    <td className="py-2.5 px-3 font-mono text-slate-700 dark:text-slate-300">
                      {entry.alg ?? '—'}
                    </td>
                    <td className="py-2.5 px-3 font-mono text-slate-600 dark:text-slate-400">
                      {[entry.crv, entry.use].filter(Boolean).join(' · ') || '—'}
                    </td>
                    <td className="py-2.5 px-3 text-right">
                      <button
                        type="button"
                        onClick={() =>
                          onUseKeyInDebugger({
                            publicKey: JSON.stringify(entry.raw, null, 2),
                          })
                        }
                        className="inline-flex items-center gap-1 px-2.5 py-1 text-xs font-medium text-sky-700 dark:text-sky-300 hover:bg-sky-50 dark:hover:bg-sky-950/60 rounded-md transition-colors whitespace-nowrap cursor-pointer"
                      >
                        Verify in Debugger
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
};
