import React, { useMemo, useState } from 'react';
import { Search } from 'lucide-react';
import { REGISTERED_CLAIMS, SUPPORTED_ALGORITHMS } from '../utils/jwt';

export const ReferenceView: React.FC = () => {
  const [query, setQuery] = useState('');
  const normalized = query.trim().toLowerCase();

  const filteredClaims = useMemo(() => {
    if (!normalized) return REGISTERED_CLAIMS;
    return REGISTERED_CLAIMS.filter(
      (c) =>
        c.claim.toLowerCase().includes(normalized) ||
        c.name.toLowerCase().includes(normalized) ||
        c.description.toLowerCase().includes(normalized) ||
        c.rfc.toLowerCase().includes(normalized),
    );
  }, [normalized]);

  const filteredAlgorithms = useMemo(() => {
    if (!normalized) return SUPPORTED_ALGORITHMS;
    return SUPPORTED_ALGORITHMS.filter(
      (a) =>
        a.alg.toLowerCase().includes(normalized) ||
        a.family.toLowerCase().includes(normalized) ||
        a.description.toLowerCase().includes(normalized) ||
        a.keyRequirement.toLowerCase().includes(normalized),
    );
  }, [normalized]);

  return (
    <div className="space-y-8">
      <div className="pb-4 border-b border-slate-200 dark:border-slate-800 flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-xl font-bold tracking-tight text-slate-900 dark:text-slate-50">
            JWT &amp; JWS Reference
          </h1>
          <p className="text-sm text-slate-600 dark:text-slate-400 mt-1">
            Offline reference for RFC 7519 registered claims, JWS signing algorithms, and verification best practices.
          </p>
        </div>

        <div className="relative w-full sm:w-72">
          <Search
            aria-hidden="true"
            className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none"
          />
          <input
            type="search"
            aria-label="Filter claims and algorithms"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Filter claims or algorithms..."
            className="w-full h-9 pl-9 pr-3 text-sm bg-white dark:bg-[#0F172A] text-slate-900 dark:text-slate-100 border border-slate-300 dark:border-slate-700 rounded-lg focus:outline-none focus:ring-2 focus:ring-sky-500"
          />
        </div>
      </div>

      {/* Token Anatomy */}
      <section className="grid grid-cols-1 md:grid-cols-3 gap-4">
        <div className="bg-white dark:bg-[#0F172A] border border-slate-200 dark:border-slate-800 rounded-xl p-5">
          <p className="text-xs font-mono font-semibold text-rose-600 dark:text-rose-400">
            01 · Header
          </p>
          <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100 mt-1">
            Algorithm &amp; Metadata
          </h2>
          <p className="text-sm text-slate-600 dark:text-slate-400 mt-2 leading-relaxed">
            Base64URL-encoded JSON describing the token type (<span className="font-mono">typ</span>), signing algorithm (<span className="font-mono">alg</span>), and optional key identifier (<span className="font-mono">kid</span>).
          </p>
        </div>

        <div className="bg-white dark:bg-[#0F172A] border border-slate-200 dark:border-slate-800 rounded-xl p-5">
          <p className="text-xs font-mono font-semibold text-violet-600 dark:text-violet-400">
            02 · Payload
          </p>
          <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100 mt-1">
            Claims &amp; Identity Data
          </h2>
          <p className="text-sm text-slate-600 dark:text-slate-400 mt-2 leading-relaxed">
            Base64URL-encoded JSON statements about the subject and expiration. Readable by anyone who holds the token unless wrapped in JWE encryption.
          </p>
        </div>

        <div className="bg-white dark:bg-[#0F172A] border border-slate-200 dark:border-slate-800 rounded-xl p-5">
          <p className="text-xs font-mono font-semibold text-sky-600 dark:text-sky-400">
            03 · Signature
          </p>
          <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100 mt-1">
            Cryptographic Integrity
          </h2>
          <p className="text-sm text-slate-600 dark:text-slate-400 mt-2 leading-relaxed">
            Computed over <span className="font-mono">header.payload</span> using a shared HMAC secret or an asymmetric private key to guarantee tamper detection.
          </p>
        </div>
      </section>

      {/* Registered Claims */}
      <section className="bg-white dark:bg-[#0F172A] border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
        <div className="px-5 py-3.5 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
          <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            Registered &amp; Common Claims
          </h2>
          <span className="text-xs font-mono text-slate-500 dark:text-slate-400">
            {filteredClaims.length} claims
          </span>
        </div>

        {filteredClaims.length === 0 ? (
          <p className="p-5 text-sm text-slate-500 dark:text-slate-400">
            No claims match &quot;{query}&quot;.
          </p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-sm">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 text-xs font-medium text-slate-500 dark:text-slate-400">
                  <th className="py-2.5 px-5">Claim</th>
                  <th className="py-2.5 px-5">Name</th>
                  <th className="py-2.5 px-5">Specification</th>
                  <th className="py-2.5 px-5">Purpose</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
                {filteredClaims.map((item) => (
                  <tr key={item.claim} className="hover:bg-slate-50/70 dark:hover:bg-slate-800/40">
                    <td className="py-2.5 px-5 font-mono font-medium text-violet-700 dark:text-violet-300 whitespace-nowrap">
                      {item.claim}
                    </td>
                    <td className="py-2.5 px-5 text-slate-900 dark:text-slate-100 whitespace-nowrap">
                      {item.name}
                    </td>
                    <td className="py-2.5 px-5 font-mono text-xs text-slate-500 dark:text-slate-400 whitespace-nowrap">
                      {item.rfc}
                    </td>
                    <td className="py-2.5 px-5 text-slate-600 dark:text-slate-400">
                      {item.description}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {/* Supported Algorithms */}
      <section className="bg-white dark:bg-[#0F172A] border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
        <div className="px-5 py-3.5 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
          <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            Supported JWS Algorithms
          </h2>
          <span className="text-xs font-mono text-slate-500 dark:text-slate-400">
            {filteredAlgorithms.length} algorithms
          </span>
        </div>

        {filteredAlgorithms.length === 0 ? (
          <p className="p-5 text-sm text-slate-500 dark:text-slate-400">
            No algorithms match &quot;{query}&quot;.
          </p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-sm">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 text-xs font-medium text-slate-500 dark:text-slate-400">
                  <th className="py-2.5 px-5">Algorithm</th>
                  <th className="py-2.5 px-5">Family</th>
                  <th className="py-2.5 px-5">Hash</th>
                  <th className="py-2.5 px-5">Key Requirement</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
                {filteredAlgorithms.map((spec) => (
                  <tr key={spec.alg} className="hover:bg-slate-50/70 dark:hover:bg-slate-800/40">
                    <td className="py-2.5 px-5 font-mono font-medium text-sky-700 dark:text-sky-400 whitespace-nowrap">
                      {spec.alg}
                    </td>
                    <td className="py-2.5 px-5 text-slate-900 dark:text-slate-100 whitespace-nowrap">
                      {spec.family}
                    </td>
                    <td className="py-2.5 px-5 font-mono text-xs text-slate-600 dark:text-slate-300 whitespace-nowrap">
                      {spec.hash}
                    </td>
                    <td className="py-2.5 px-5 text-slate-600 dark:text-slate-400">
                      {spec.keyRequirement}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {/* Security Checklist */}
      <section className="bg-white dark:bg-[#0F172A] border border-slate-200 dark:border-slate-800 rounded-xl p-5">
        <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100 mb-3">
          Production Verification Checklist
        </h2>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-x-8 gap-y-3 text-sm text-slate-600 dark:text-slate-400">
          <p>
            <span className="font-semibold text-slate-900 dark:text-slate-100">Enforce an algorithm allowlist:</span>{' '}
            Never trust the token&apos;s <span className="font-mono">alg</span> header blindly; reject <span className="font-mono">alg: &quot;none&quot;</span> and prevent RSA-to-HMAC key confusion.
          </p>
          <p>
            <span className="font-semibold text-slate-900 dark:text-slate-100">Validate temporal and audience claims:</span>{' '}
            Check <span className="font-mono">exp</span>, <span className="font-mono">nbf</span>, <span className="font-mono">iss</span>, and <span className="font-mono">aud</span> on every protected endpoint.
          </p>
          <p>
            <span className="font-semibold text-slate-900 dark:text-slate-100">Never put secrets in payloads:</span>{' '}
            JWS tokens are signed, not encrypted. Anyone who obtains the token can Base64URL-decode all payload claims.
          </p>
          <p>
            <span className="font-semibold text-slate-900 dark:text-slate-100">Rotate keys using kid and JWKS:</span>{' '}
            Prefer asymmetric keys (<span className="font-mono">ES256</span> / <span className="font-mono">RS256</span>) for distributed services so verifiers only hold public keys.
          </p>
        </div>
      </section>
    </div>
  );
};
