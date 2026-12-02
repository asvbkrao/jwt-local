import React, { useRef, useState } from 'react';
import {
  Check,
  CheckCircle2,
  Copy,
  Trash2,
  XCircle,
  AlertTriangle,
  AlertCircle,
  ClipboardPaste,
} from 'lucide-react';
import { ClaimStatus, ParsedJwt, VerifyJwtResult } from '../utils/jwt';

interface EncodedTokenEditorProps {
  token: string;
  onChange: (value: string) => void;
  parsed: ParsedJwt;
  verification: VerifyJwtResult;
  temporal: ClaimStatus;
}

export const EncodedTokenEditor: React.FC<EncodedTokenEditorProps> = ({
  token,
  onChange,
  parsed,
  verification,
  temporal,
}) => {
  const [copied, setCopied] = useState(false);
  const [pasteNotice, setPasteNotice] = useState<string | null>(null);
  const backdropRef = useRef<HTMLPreElement>(null);
  const textareaRef = useRef<HTMLTextAreaElement>(null);

  const handleScroll = () => {
    if (backdropRef.current && textareaRef.current) {
      backdropRef.current.scrollTop = textareaRef.current.scrollTop;
      backdropRef.current.scrollLeft = textareaRef.current.scrollLeft;
    }
  };

  const handleCopy = async () => {
    if (!token.trim()) return;
    try {
      await navigator.clipboard.writeText(token.trim());
      setCopied(true);
      setTimeout(() => setCopied(false), 1600);
    } catch {
      // Fallback copy if clipboard API is unavailable
      if (textareaRef.current) {
        textareaRef.current.select();
        document.execCommand('copy');
        setCopied(true);
        setTimeout(() => setCopied(false), 1600);
      }
    }
  };

  const handlePasteClipboard = async () => {
    try {
      const text = await navigator.clipboard.readText();
      if (text) {
        onChange(text);
        setPasteNotice(null);
      }
    } catch {
      setPasteNotice('Press Ctrl+V / Cmd+V inside the token field to paste.');
      textareaRef.current?.focus();
    }
  };

  const renderHighlightedToken = () => {
    if (!token) {
      return (
        <span className="text-slate-400 dark:text-slate-500">
          Paste a JWT here (eyJhbGciOi...)
        </span>
      );
    }

    const leadingBearerMatch = token.match(/^(\s*bearer\s+)/i);
    const prefix = leadingBearerMatch ? leadingBearerMatch[1] : '';
    const remainder = prefix ? token.slice(prefix.length) : token;
    const segments = remainder.split('.');

    return (
      <>
        {prefix && (
          <span className="text-slate-400 dark:text-slate-500">{prefix}</span>
        )}
        {segments.map((seg, idx) => {
          const colorClass =
            idx === 0
              ? 'text-rose-600 dark:text-rose-400'
              : idx === 1
                ? 'text-violet-600 dark:text-violet-400'
                : idx === 2
                  ? 'text-sky-600 dark:text-sky-400'
                  : 'text-amber-600 dark:text-amber-400';

          return (
            <React.Fragment key={idx}>
              {idx > 0 && (
                <span className="text-slate-400 dark:text-slate-500 font-semibold">
                  .
                </span>
              )}
              <span className={colorClass}>{seg}</span>
            </React.Fragment>
          );
        })}
        {'\n'}
      </>
    );
  };

  const statusConfig = {
    verified: {
      container:
        'bg-emerald-50 dark:bg-emerald-950/40 border-emerald-200 dark:border-emerald-800/70 text-emerald-900 dark:text-emerald-200',
      icon: <CheckCircle2 className="w-5 h-5 text-emerald-600 dark:text-emerald-400 shrink-0" />,
      title: 'Signature Verified',
    },
    invalid: {
      container:
        'bg-rose-50 dark:bg-rose-950/40 border-rose-200 dark:border-rose-800/70 text-rose-900 dark:text-rose-200',
      icon: <XCircle className="w-5 h-5 text-rose-600 dark:text-rose-400 shrink-0" />,
      title: 'Invalid Signature',
    },
    unverified: {
      container:
        'bg-amber-50 dark:bg-amber-950/40 border-amber-200 dark:border-amber-800/70 text-amber-900 dark:text-amber-200',
      icon: <AlertTriangle className="w-5 h-5 text-amber-600 dark:text-amber-400 shrink-0" />,
      title: 'Signature Not Verified',
    },
    malformed: {
      container:
        'bg-rose-50 dark:bg-rose-950/40 border-rose-200 dark:border-rose-800/70 text-rose-900 dark:text-rose-200',
      icon: <AlertCircle className="w-5 h-5 text-rose-600 dark:text-rose-400 shrink-0" />,
      title: 'Malformed Token',
    },
    unsupported: {
      container:
        'bg-amber-50 dark:bg-amber-950/40 border-amber-200 dark:border-amber-800/70 text-amber-900 dark:text-amber-200',
      icon: <AlertTriangle className="w-5 h-5 text-amber-600 dark:text-amber-400 shrink-0" />,
      title: 'Verification Unsupported',
    },
  }[verification.state];

  const headerBytes = parsed.headerSegment.length;
  const payloadBytes = parsed.payloadSegment.length;
  const sigBytes = parsed.signatureSegment.length;

  return (
    <section aria-labelledby="encoded-heading" className="space-y-4">
      <div className="bg-white dark:bg-[#0F172A] border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
        <div className="px-4 py-3 border-b border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-2">
          <div className="min-w-0">
            <h2
              id="encoded-heading"
              className="text-sm font-semibold text-slate-900 dark:text-slate-100 whitespace-nowrap"
            >
              Encoded Token
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              Paste a JWT or edit directly
            </p>
          </div>
          <div className="flex items-center gap-1 shrink-0">
            <button
              type="button"
              onClick={handlePasteClipboard}
              aria-label="Paste token from clipboard"
              className="inline-flex items-center gap-1 px-2 py-1.5 text-xs font-medium text-slate-600 hover:text-slate-900 dark:text-slate-300 dark:hover:text-white hover:bg-slate-100 dark:hover:bg-slate-800 rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <ClipboardPaste className="w-3.5 h-3.5" />
              Paste
            </button>
            <button
              type="button"
              onClick={handleCopy}
              aria-label="Copy encoded JWT"
              disabled={!token.trim()}
              className="inline-flex items-center gap-1 px-2 py-1.5 text-xs font-medium text-slate-600 hover:text-slate-900 dark:text-slate-300 dark:hover:text-white hover:bg-slate-100 dark:hover:bg-slate-800 rounded-md transition-colors disabled:opacity-40 whitespace-nowrap shrink-0 cursor-pointer"
            >
              {copied ? (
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
            <button
              type="button"
              onClick={() => onChange('')}
              aria-label="Clear encoded JWT"
              disabled={!token}
              className="inline-flex items-center gap-1 px-2 py-1.5 text-xs font-medium text-slate-500 hover:text-rose-600 dark:text-slate-400 dark:hover:text-rose-400 hover:bg-slate-100 dark:hover:bg-slate-800 rounded-md transition-colors disabled:opacity-40 whitespace-nowrap shrink-0 cursor-pointer"
            >
              <Trash2 className="w-3.5 h-3.5" />
              Clear
            </button>
          </div>
        </div>

        <div className="relative h-[300px] sm:h-[340px] bg-white dark:bg-[#0B1120]">
          <pre
            ref={backdropRef}
            aria-hidden="true"
            className="jwt-editor-layer absolute inset-0 m-0 p-4 overflow-auto pointer-events-none select-none"
          >
            {renderHighlightedToken()}
          </pre>
          <textarea
            ref={textareaRef}
            aria-label="Encoded JSON Web Token"
            value={token}
            onChange={(e) => {
              setPasteNotice(null);
              onChange(e.target.value);
            }}
            onScroll={handleScroll}
            spellCheck={false}
            autoCapitalize="off"
            autoComplete="off"
            autoCorrect="off"
            className="jwt-editor-layer absolute inset-0 w-full h-full m-0 p-4 bg-transparent text-transparent caret-slate-900 dark:caret-slate-100 resize-none focus:outline-none focus:ring-2 focus:ring-inset focus:ring-sky-500/40"
          />
        </div>

        <div className="px-4 py-2.5 border-t border-slate-200 dark:border-slate-800 bg-slate-50/80 dark:bg-slate-900/50 flex flex-wrap items-center justify-between gap-2 text-xs">
          <div className="flex items-center gap-2 font-medium">
            <span className="text-rose-600 dark:text-rose-400">Header</span>
            <span className="text-slate-400" aria-hidden="true">
              ·
            </span>
            <span className="text-violet-600 dark:text-violet-400">Payload</span>
            <span className="text-slate-400" aria-hidden="true">
              ·
            </span>
            <span className="text-sky-600 dark:text-sky-400">Signature</span>
          </div>
          <div className="flex items-center gap-2 text-slate-500 dark:text-slate-400 font-mono">
            <span>{parsed.parts.length} parts</span>
            <span aria-hidden="true">·</span>
            <span>{parsed.byteLength} B</span>
            {parsed.alg && (
              <>
                <span aria-hidden="true">·</span>
                <span>{parsed.alg}</span>
              </>
            )}
          </div>
        </div>
      </div>

      {pasteNotice && (
        <p className="text-xs text-slate-600 dark:text-slate-400 px-1">
          {pasteNotice}
        </p>
      )}

      <div
        role="status"
        aria-live="polite"
        data-testid="verification-banner"
        data-state={verification.state}
        className={`rounded-xl border px-4 py-3.5 flex items-start gap-3 transition-colors ${statusConfig.container}`}
      >
        {statusConfig.icon}
        <div className="min-w-0">
          <p className="text-sm font-semibold leading-5">{statusConfig.title}</p>
          <p className="text-xs opacity-90 mt-0.5 leading-relaxed">
            {verification.message}
          </p>
        </div>
      </div>

      {parsed.isValidStructure && (temporal.expired || temporal.notYetValid) && (
        <div
          role="alert"
          className="rounded-xl border border-amber-200 dark:border-amber-800/70 bg-amber-50/80 dark:bg-amber-950/30 px-4 py-3 flex items-start gap-3 text-amber-900 dark:text-amber-200"
        >
          <AlertTriangle className="w-4 h-4 text-amber-600 dark:text-amber-400 mt-0.5 shrink-0" />
          <div className="text-xs leading-relaxed">
            {temporal.expired && (
              <p>
                <span className="font-semibold">Token Expired:</span>{' '}
                <span className="font-mono">{temporal.expDate}</span> ({temporal.expRelative})
              </p>
            )}
            {temporal.notYetValid && (
              <p>
                <span className="font-semibold">Not Yet Valid:</span> Active{' '}
                <span className="font-mono">{temporal.nbfDate}</span> ({temporal.nbfRelative})
              </p>
            )}
          </div>
        </div>
      )}

      {parsed.isValidStructure && (
        <div className="px-1 flex flex-wrap items-center justify-between gap-2 text-xs text-slate-500 dark:text-slate-400">
          <div className="font-mono flex items-center gap-2">
            <span>Header {headerBytes} ch</span>
            <span aria-hidden="true">·</span>
            <span>Payload {payloadBytes} ch</span>
            <span aria-hidden="true">·</span>
            <span>Sig {sigBytes} ch</span>
          </div>
          <span>Processed locally in browser Web Crypto</span>
        </div>
      )}
    </section>
  );
};
