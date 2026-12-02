import React, { useState } from 'react';
import {
  Check,
  Copy,
  Eye,
  EyeOff,
  KeyRound,
  Moon,
  RefreshCw,
  RotateCcw,
  Sun,
  Clock,
} from 'lucide-react';
import {
  ALGORITHM_MAP,
  ClaimStatus,
  formatRelativeTime,
  formatUnixTimestamp,
  isAsymmetricAlgorithm,
  isSupportedAlgorithm,
  JwtAlgorithm,
  ParsedJwt,
  REGISTERED_CLAIM_MAP,
  SUPPORTED_ALGORITHMS,
  VerifyJwtResult,
} from '../utils/jwt';
import { EncodedTokenEditor } from './EncodedTokenEditor';

interface DebuggerViewProps {
  token: string;
  onTokenChange: (value: string) => void;
  parsed: ParsedJwt;
  headerText: string;
  payloadText: string;
  headerError: string | null;
  payloadError: string | null;
  onHeaderTextChange: (value: string) => void;
  onPayloadTextChange: (value: string) => void;
  algorithm: JwtAlgorithm;
  onAlgorithmChange: (alg: JwtAlgorithm) => void;
  secret: string;
  onSecretChange: (value: string) => void;
  secretIsBase64Url: boolean;
  onSecretIsBase64UrlChange: (checked: boolean) => void;
  publicKey: string;
  onPublicKeyChange: (value: string) => void;
  privateKey: string;
  onPrivateKeyChange: (value: string) => void;
  verification: VerifyJwtResult;
  temporal: ClaimStatus;
  isGeneratingKey: boolean;
  onGenerateKeyPairForCurrentAlg: () => void;
  onGenerateRandomSecret: () => void;
  onResignCurrentToken: () => void;
  onLoadPreset: (preset: 'hs256' | 'rs256' | 'es256' | 'expired') => void;
  onQuickClaimAction: (action: 'iat_now' | 'exp_1h') => void;
  darkMode: boolean;
  onToggleDarkMode: () => void;
}

export const DebuggerView: React.FC<DebuggerViewProps> = ({
  token,
  onTokenChange,
  parsed,
  headerText,
  payloadText,
  headerError,
  payloadError,
  onHeaderTextChange,
  onPayloadTextChange,
  algorithm,
  onAlgorithmChange,
  secret,
  onSecretChange,
  secretIsBase64Url,
  onSecretIsBase64UrlChange,
  publicKey,
  onPublicKeyChange,
  privateKey,
  onPrivateKeyChange,
  verification,
  temporal,
  isGeneratingKey,
  onGenerateKeyPairForCurrentAlg,
  onGenerateRandomSecret,
  onResignCurrentToken,
  onLoadPreset,
  onQuickClaimAction,
  darkMode,
  onToggleDarkMode,
}) => {
  const [payloadMode, setPayloadMode] = useState<'json' | 'claims'>('json');
  const [showSecret, setShowSecret] = useState(true);
  const [copiedPanel, setCopiedPanel] = useState<'header' | 'payload' | null>(null);

  const effectiveAlg =
    parsed.alg && isSupportedAlgorithm(parsed.alg) ? parsed.alg : algorithm;
  const asymmetric = isAsymmetricAlgorithm(effectiveAlg);
  const spec = ALGORITHM_MAP[effectiveAlg];

  const handleCopyJson = async (kind: 'header' | 'payload', value: string) => {
    try {
      await navigator.clipboard.writeText(value);
      setCopiedPanel(kind);
      setTimeout(() => setCopiedPanel(null), 1500);
    } catch {
      // ignore clipboard denial
    }
  };

  const formulaLabel = (() => {
    if (spec.family === 'HMAC') return `HMAC${spec.hash.replace('-', '')}`;
    if (spec.family === 'RSA') return `RSASSA-PKCS1-v1_5(${spec.hash})`;
    if (spec.family === 'RSA-PSS') return `RSASSA-PSS(${spec.hash})`;
    return `ECDSA(${spec.namedCurve}, ${spec.hash})`;
  })();

  const claimEntries = parsed.payload ? Object.entries(parsed.payload) : [];

  return (
    <div className="space-y-6">
      {/* Workspace Toolbar */}
      <div className="flex flex-wrap items-center justify-between gap-3 pb-4 border-b border-slate-200 dark:border-slate-800">
        <div className="flex flex-wrap items-center gap-3">
          <div className="flex items-center gap-2">
            <label
              htmlFor="debugger-alg-select"
              className="text-xs font-medium text-slate-600 dark:text-slate-400 whitespace-nowrap"
            >
              Algorithm
            </label>
            <select
              id="debugger-alg-select"
              value={effectiveAlg}
              onChange={(e) => onAlgorithmChange(e.target.value as JwtAlgorithm)}
              className="h-9 px-3 text-sm font-mono font-medium bg-white dark:bg-[#0F172A] text-slate-900 dark:text-slate-100 border border-slate-300 dark:border-slate-700 rounded-lg focus:outline-none focus:ring-2 focus:ring-sky-500 cursor-pointer"
            >
              {SUPPORTED_ALGORITHMS.map((item) => (
                <option key={item.alg} value={item.alg}>
                  {item.alg} ({item.family})
                </option>
              ))}
            </select>
          </div>

          <div
            role="group"
            aria-label="Sample token presets"
            className="flex items-center gap-1 p-1 bg-slate-100 dark:bg-slate-800/80 rounded-lg"
          >
            {(
              [
                ['hs256', 'HS256'],
                ['rs256', 'RS256'],
                ['es256', 'ES256'],
                ['expired', 'Expired'],
              ] as const
            ).map(([presetId, label]) => (
              <button
                key={presetId}
                type="button"
                onClick={() => onLoadPreset(presetId)}
                className="px-2.5 py-1 text-xs font-medium text-slate-700 dark:text-slate-300 hover:bg-white dark:hover:bg-slate-700 hover:text-slate-950 dark:hover:text-white rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                {label}
              </button>
            ))}
          </div>
        </div>

        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => onLoadPreset('hs256')}
            className="inline-flex items-center gap-1.5 h-9 px-3 text-xs font-medium text-slate-700 dark:text-slate-300 bg-white dark:bg-[#0F172A] border border-slate-200 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800 rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            <RotateCcw className="w-3.5 h-3.5" />
            Reset Sample
          </button>
          <button
            type="button"
            onClick={onToggleDarkMode}
            aria-label={darkMode ? 'Switch to light theme' : 'Switch to dark theme'}
            className="inline-flex items-center gap-1.5 h-9 px-3 text-xs font-medium text-slate-700 dark:text-slate-300 bg-white dark:bg-[#0F172A] border border-slate-200 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800 rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            {darkMode ? (
              <>
                <Sun className="w-3.5 h-3.5 text-amber-400" />
                Light
              </>
            ) : (
              <>
                <Moon className="w-3.5 h-3.5 text-slate-600" />
                Dark
              </>
            )}
          </button>
        </div>
      </div>

      {/* Main 2-Column Debugger Split */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        <div className="lg:col-span-5 lg:sticky lg:top-6">
          <EncodedTokenEditor
            token={token}
            onChange={onTokenChange}
            parsed={parsed}
            verification={verification}
            temporal={temporal}
          />
        </div>

        <div className="lg:col-span-7 space-y-5">
          {/* Decoded Header Panel */}
          <section
            aria-labelledby="decoded-header-heading"
            className="bg-white dark:bg-[#0F172A] border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden"
          >
            <div className="px-4 py-3 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between gap-3">
              <div className="flex items-baseline gap-2 min-w-0">
                <h2
                  id="decoded-header-heading"
                  className="text-sm font-semibold text-rose-600 dark:text-rose-400"
                >
                  Header
                </h2>
                <span className="text-xs text-slate-500 dark:text-slate-400 truncate">
                  Algorithm &amp; token type
                </span>
              </div>
              <button
                type="button"
                onClick={() => handleCopyJson('header', headerText)}
                aria-label="Copy decoded header JSON"
                className="inline-flex items-center gap-1.5 px-2.5 py-1 text-xs font-medium text-slate-600 hover:text-slate-900 dark:text-slate-300 dark:hover:text-white hover:bg-slate-100 dark:hover:bg-slate-800 rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                {copiedPanel === 'header' ? (
                  <>
                    <Check className="w-3.5 h-3.5 text-emerald-600 dark:text-emerald-400" />
                    Copied
                  </>
                ) : (
                  <>
                    <Copy className="w-3.5 h-3.5" />
                    Copy JSON
                  </>
                )}
              </button>
            </div>
            <div className="bg-white dark:bg-[#0B1120]">
              <textarea
                aria-label="Decoded Header JSON"
                value={headerText}
                onChange={(e) => onHeaderTextChange(e.target.value)}
                spellCheck={false}
                rows={4}
                className="w-full p-4 font-mono text-sm leading-relaxed bg-transparent text-rose-700 dark:text-rose-300 resize-y focus:outline-none focus:ring-2 focus:ring-inset focus:ring-rose-500/30"
              />
            </div>
            {headerError && (
              <div
                role="alert"
                className="px-4 py-2 border-t border-rose-200 dark:border-rose-900/60 bg-rose-50 dark:bg-rose-950/30 text-xs text-rose-700 dark:text-rose-300"
              >
                {headerError}
              </div>
            )}
          </section>

          {/* Decoded Payload Panel */}
          <section
            aria-labelledby="decoded-payload-heading"
            className="bg-white dark:bg-[#0F172A] border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden"
          >
            <div className="px-4 py-3 border-b border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-baseline gap-2 min-w-0">
                <h2
                  id="decoded-payload-heading"
                  className="text-sm font-semibold text-violet-600 dark:text-violet-400"
                >
                  Payload
                </h2>
                <span className="text-xs text-slate-500 dark:text-slate-400 truncate">
                  Claims &amp; data
                </span>
              </div>

              <div className="flex flex-wrap items-center gap-2">
                <div
                  role="tablist"
                  aria-label="Payload display format"
                  className="flex items-center gap-0.5 p-0.5 bg-slate-100 dark:bg-slate-800 rounded-lg"
                >
                  <button
                    type="button"
                    role="tab"
                    aria-selected={payloadMode === 'json'}
                    onClick={() => setPayloadMode('json')}
                    className={`px-2.5 py-1 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                      payloadMode === 'json'
                        ? 'bg-white dark:bg-slate-700 text-slate-900 dark:text-white shadow-xs'
                        : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                    }`}
                  >
                    JSON
                  </button>
                  <button
                    type="button"
                    role="tab"
                    aria-selected={payloadMode === 'claims'}
                    onClick={() => setPayloadMode('claims')}
                    className={`px-2.5 py-1 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                      payloadMode === 'claims'
                        ? 'bg-white dark:bg-slate-700 text-slate-900 dark:text-white shadow-xs'
                        : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                    }`}
                  >
                    Claims Table
                  </button>
                </div>

                <button
                  type="button"
                  onClick={() => onQuickClaimAction('iat_now')}
                  className="inline-flex items-center gap-1 px-2 py-1 text-xs font-medium text-slate-600 hover:text-slate-900 dark:text-slate-300 dark:hover:text-white hover:bg-slate-100 dark:hover:bg-slate-800 rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                >
                  <Clock className="w-3 h-3" />
                  Set iat
                </button>
                <button
                  type="button"
                  onClick={() => onQuickClaimAction('exp_1h')}
                  className="inline-flex items-center gap-1 px-2 py-1 text-xs font-medium text-slate-600 hover:text-slate-900 dark:text-slate-300 dark:hover:text-white hover:bg-slate-100 dark:hover:bg-slate-800 rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                >
                  +1h exp
                </button>
                <button
                  type="button"
                  onClick={() => handleCopyJson('payload', payloadText)}
                  aria-label="Copy decoded payload JSON"
                  className="inline-flex items-center gap-1.5 px-2.5 py-1 text-xs font-medium text-slate-600 hover:text-slate-900 dark:text-slate-300 dark:hover:text-white hover:bg-slate-100 dark:hover:bg-slate-800 rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                >
                  {copiedPanel === 'payload' ? (
                    <>
                      <Check className="w-3.5 h-3.5 text-emerald-600 dark:text-emerald-400" />
                      Copied
                    </>
                  ) : (
                    <>
                      <Copy className="w-3.5 h-3.5" />
                      Copy
                    </>
                  )}
                </button>
              </div>
            </div>

            {payloadMode === 'json' ? (
              <div className="bg-white dark:bg-[#0B1120]">
                <textarea
                  aria-label="Decoded Payload JSON"
                  value={payloadText}
                  onChange={(e) => onPayloadTextChange(e.target.value)}
                  spellCheck={false}
                  rows={8}
                  className="w-full p-4 font-mono text-sm leading-relaxed bg-transparent text-violet-700 dark:text-violet-300 resize-y focus:outline-none focus:ring-2 focus:ring-inset focus:ring-violet-500/30"
                />
              </div>
            ) : (
              <div className="overflow-x-auto bg-white dark:bg-[#0B1120]">
                {claimEntries.length === 0 ? (
                  <p className="p-6 text-sm text-slate-500 dark:text-slate-400">
                    No valid payload claims decoded yet.
                  </p>
                ) : (
                  <table className="w-full text-left border-collapse text-sm">
                    <thead>
                      <tr className="border-b border-slate-200 dark:border-slate-800 text-xs font-medium text-slate-500 dark:text-slate-400">
                        <th className="py-2.5 px-4">Claim</th>
                        <th className="py-2.5 px-4">Value</th>
                        <th className="py-2.5 px-4">Details</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
                      {claimEntries.map(([key, value]) => {
                        const info = REGISTERED_CLAIM_MAP[key];
                        const isNumTimestamp =
                          Boolean(info?.isTimestamp) &&
                          typeof value === 'number' &&
                          Number.isFinite(value);
                        const formattedVal =
                          typeof value === 'string'
                            ? value
                            : JSON.stringify(value);
                        const isExpiredExp = key === 'exp' && temporal.expired;

                        return (
                          <tr
                            key={key}
                            className="hover:bg-slate-50/70 dark:hover:bg-slate-800/40 transition-colors"
                          >
                            <td className="py-2.5 px-4 align-top whitespace-nowrap">
                              <span className="font-mono font-medium text-violet-700 dark:text-violet-300">
                                {key}
                              </span>
                              {info && (
                                <span className="block text-xs text-slate-500 dark:text-slate-400">
                                  {info.name}
                                </span>
                              )}
                            </td>
                            <td className="py-2.5 px-4 align-top font-mono text-xs text-slate-800 dark:text-slate-200 break-all">
                              {formattedVal}
                            </td>
                            <td className="py-2.5 px-4 align-top text-xs text-slate-600 dark:text-slate-400">
                              {isNumTimestamp ? (
                                <div className="space-y-0.5">
                                  <div className="font-mono text-slate-800 dark:text-slate-200">
                                    {formatUnixTimestamp(value as number)}
                                  </div>
                                  <div
                                    className={
                                      isExpiredExp
                                        ? 'text-rose-600 dark:text-rose-400 font-medium'
                                        : 'text-slate-500 dark:text-slate-400'
                                    }
                                  >
                                    {isExpiredExp ? 'Expired · ' : ''}
                                    {formatRelativeTime(value as number)}
                                  </div>
                                </div>
                              ) : info ? (
                                info.description
                              ) : (
                                'Custom claim'
                              )}
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                )}
              </div>
            )}

            {payloadError && (
              <div
                role="alert"
                className="px-4 py-2 border-t border-rose-200 dark:border-rose-900/60 bg-rose-50 dark:bg-rose-950/30 text-xs text-rose-700 dark:text-rose-300"
              >
                {payloadError}
              </div>
            )}
          </section>

          {/* Verify Signature Panel */}
          <section
            aria-labelledby="verify-signature-heading"
            className="bg-white dark:bg-[#0F172A] border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden"
          >
            <div className="px-4 py-3 border-b border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-baseline gap-2 min-w-0">
                <h2
                  id="verify-signature-heading"
                  className="text-sm font-semibold text-sky-600 dark:text-sky-400"
                >
                  Verify Signature
                </h2>
                <span className="text-xs text-slate-500 dark:text-slate-400 truncate">
                  {spec.description}
                </span>
              </div>
              <div className="flex items-center gap-1.5 shrink-0">
                <button
                  type="button"
                  onClick={onResignCurrentToken}
                  className="inline-flex items-center gap-1.5 px-2.5 py-1 text-xs font-medium text-slate-700 hover:text-slate-950 dark:text-slate-200 dark:hover:text-white bg-slate-100 hover:bg-slate-200 dark:bg-slate-800 dark:hover:bg-slate-700 rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                >
                  Re-sign Token
                </button>
                {asymmetric ? (
                  <button
                    type="button"
                    onClick={onGenerateKeyPairForCurrentAlg}
                    disabled={isGeneratingKey}
                    className="inline-flex items-center gap-1.5 px-3 py-1 text-xs font-semibold text-sky-700 dark:text-sky-300 bg-sky-50 dark:bg-sky-950/60 hover:bg-sky-100 dark:hover:bg-sky-900/60 border border-sky-200 dark:border-sky-800 rounded-md transition-colors disabled:opacity-50 whitespace-nowrap shrink-0 cursor-pointer"
                  >
                    <KeyRound className="w-3.5 h-3.5" />
                    {isGeneratingKey ? 'Generating...' : `Generate ${effectiveAlg} Key Pair`}
                  </button>
                ) : (
                  <button
                    type="button"
                    onClick={onGenerateRandomSecret}
                    className="inline-flex items-center gap-1.5 px-2.5 py-1 text-xs font-medium text-slate-600 hover:text-slate-900 dark:text-slate-300 dark:hover:text-white hover:bg-slate-100 dark:hover:bg-slate-800 rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                  >
                    <RefreshCw className="w-3.5 h-3.5" />
                    Random Secret
                  </button>
                )}
              </div>
            </div>

            <div className="p-4 space-y-4">
              <div className="font-mono text-xs text-slate-500 dark:text-slate-400 leading-relaxed break-all">
                <span className="text-sky-700 dark:text-sky-400 font-medium">
                  {formulaLabel}
                </span>
                (base64UrlEncode(header) + &quot;.&quot; + base64UrlEncode(payload),{' '}
                {asymmetric ? 'key' : 'secret'})
              </div>

              {!asymmetric ? (
                <div className="space-y-3">
                  <div>
                    <label
                      htmlFor="hmac-secret-input"
                      className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5"
                    >
                      Shared Secret
                    </label>
                    <div className="relative">
                      <input
                        id="hmac-secret-input"
                        type={showSecret ? 'text' : 'password'}
                        value={secret}
                        onChange={(e) => onSecretChange(e.target.value)}
                        placeholder="your-256-bit-secret"
                        spellCheck={false}
                        className="w-full h-10 pl-3.5 pr-10 font-mono text-sm bg-slate-50 dark:bg-[#0B1120] text-slate-900 dark:text-slate-100 border border-slate-300 dark:border-slate-700 rounded-lg focus:outline-none focus:ring-2 focus:ring-sky-500"
                      />
                      <button
                        type="button"
                        onClick={() => setShowSecret((prev) => !prev)}
                        aria-label={showSecret ? 'Hide secret' : 'Show secret'}
                        className="absolute right-2 top-1/2 -translate-y-1/2 p-1.5 text-slate-500 hover:text-slate-800 dark:text-slate-400 dark:hover:text-slate-200 rounded cursor-pointer"
                      >
                        {showSecret ? (
                          <EyeOff className="w-4 h-4" />
                        ) : (
                          <Eye className="w-4 h-4" />
                        )}
                      </button>
                    </div>
                  </div>

                  <label className="inline-flex items-center gap-2 text-xs text-slate-700 dark:text-slate-300 cursor-pointer select-none">
                    <input
                      type="checkbox"
                      checked={secretIsBase64Url}
                      onChange={(e) => onSecretIsBase64UrlChange(e.target.checked)}
                      className="w-4 h-4 rounded border-slate-300 dark:border-slate-600 text-sky-600 focus:ring-sky-500"
                    />
                    Secret is Base64URL encoded
                  </label>
                </div>
              ) : (
                <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                  <div>
                    <label
                      htmlFor="public-key-input"
                      className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5"
                    >
                      Public Key (PEM SPKI or JWK JSON)
                    </label>
                    <textarea
                      id="public-key-input"
                      value={publicKey}
                      onChange={(e) => onPublicKeyChange(e.target.value)}
                      placeholder="-----BEGIN PUBLIC KEY-----"
                      rows={6}
                      spellCheck={false}
                      className="w-full p-3 font-mono text-xs leading-relaxed bg-slate-50 dark:bg-[#0B1120] text-slate-800 dark:text-slate-200 border border-slate-300 dark:border-slate-700 rounded-lg resize-y focus:outline-none focus:ring-2 focus:ring-sky-500"
                    />
                  </div>
                  <div>
                    <label
                      htmlFor="private-key-input"
                      className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5"
                    >
                      Private Key (PEM PKCS#8 or JWK — for signing edits)
                    </label>
                    <textarea
                      id="private-key-input"
                      value={privateKey}
                      onChange={(e) => onPrivateKeyChange(e.target.value)}
                      placeholder="-----BEGIN PRIVATE KEY-----"
                      rows={6}
                      spellCheck={false}
                      className="w-full p-3 font-mono text-xs leading-relaxed bg-slate-50 dark:bg-[#0B1120] text-slate-800 dark:text-slate-200 border border-slate-300 dark:border-slate-700 rounded-lg resize-y focus:outline-none focus:ring-2 focus:ring-sky-500"
                    />
                  </div>
                </div>
              )}
            </div>
          </section>
        </div>
      </div>
    </div>
  );
};
