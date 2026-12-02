import { useEffect, useMemo, useRef, useState } from 'react';
import { AppView, TopBar } from './components/TopBar';
import { DebuggerView } from './components/DebuggerView';
import { EncoderView, TransferToDebuggerPayload } from './components/EncoderView';
import { KeysJwksView } from './components/KeysJwksView';
import { ReferenceView } from './components/ReferenceView';
import {
  DEFAULT_HS256_HEADER,
  DEFAULT_HS256_PAYLOAD,
  DEFAULT_HS256_SECRET,
  DEFAULT_HS256_TOKEN,
  generateAsymmetricKeyPair,
  generateRandomSecret,
  inspectTemporalClaims,
  isAsymmetricAlgorithm,
  isSupportedAlgorithm,
  JwtAlgorithm,
  parseJwt,
  signJwt,
  utf8ToBase64Url,
  verifyJwt,
  VerifyJwtResult,
} from './utils/jwt';

const INITIAL_HEADER_JSON = JSON.stringify(DEFAULT_HS256_HEADER, null, 2);
const INITIAL_PAYLOAD_JSON = JSON.stringify(DEFAULT_HS256_PAYLOAD, null, 2);

export default function App() {
  const [activeView, setActiveView] = useState<AppView>('debugger');
  const [darkMode, setDarkMode] = useState(false);

  const [token, setToken] = useState(DEFAULT_HS256_TOKEN);
  const [headerText, setHeaderText] = useState(INITIAL_HEADER_JSON);
  const [payloadText, setPayloadText] = useState(INITIAL_PAYLOAD_JSON);
  const [headerError, setHeaderError] = useState<string | null>(null);
  const [payloadError, setPayloadError] = useState<string | null>(null);

  const [algorithm, setAlgorithm] = useState<JwtAlgorithm>('HS256');
  const [secret, setSecret] = useState(DEFAULT_HS256_SECRET);
  const [secretIsBase64Url, setSecretIsBase64Url] = useState(false);
  const [publicKey, setPublicKey] = useState('');
  const [privateKey, setPrivateKey] = useState('');
  const [isGeneratingKey, setIsGeneratingKey] = useState(false);

  const [verification, setVerification] = useState<VerifyJwtResult>({
    state: 'verified',
    message: 'Valid HS256 signature verified locally with the provided secret.',
    algorithm: 'HS256',
  });

  const signRequestIdRef = useRef(0);

  // Sync dark mode class on <html>
  useEffect(() => {
    document.documentElement.classList.toggle('dark', darkMode);
  }, [darkMode]);

  const parsed = useMemo(() => parseJwt(token), [token]);
  const temporal = useMemo(
    () => inspectTemporalClaims(parsed.payload),
    [parsed.payload],
  );

  // Live cryptographic verification whenever token or key material changes
  useEffect(() => {
    let cancelled = false;
    if (!token.trim()) {
      setVerification({
        state: 'malformed',
        message: 'Paste or generate a JWT to inspect and verify.',
        algorithm: null,
      });
      return;
    }

    verifyJwt({
      token,
      secret,
      secretIsBase64Url,
      publicKey,
    }).then((result) => {
      if (!cancelled) {
        setVerification(result);
      }
    });

    return () => {
      cancelled = true;
    };
  }, [token, secret, secretIsBase64Url, publicKey]);

  const reSignFromObjects = async (
    nextHeader: Record<string, unknown>,
    nextPayload: Record<string, unknown>,
    overrides?: {
      secret?: string;
      secretIsBase64Url?: boolean;
      privateKey?: string;
    },
  ) => {
    const reqId = ++signRequestIdRef.current;
    const algRaw = nextHeader.alg;
    const useSecret = overrides?.secret ?? secret;
    const useB64 = overrides?.secretIsBase64Url ?? secretIsBase64Url;
    const usePriv = overrides?.privateKey ?? privateKey;

    if (isSupportedAlgorithm(algRaw)) {
      const asym = isAsymmetricAlgorithm(algRaw);
      const hasSigningKey = asym ? Boolean(usePriv.trim()) : Boolean(useSecret.trim());
      if (hasSigningKey) {
        try {
          const signed = await signJwt({
            header: nextHeader,
            payload: nextPayload,
            secret: useSecret,
            secretIsBase64Url: useB64,
            privateKey: usePriv,
          });
          if (reqId === signRequestIdRef.current) {
            setToken(signed);
          }
          return;
        } catch {
          // Fall through to unsigned segment update if key format does not match new alg
        }
      }
    }

    // Preserve existing signature segment when signing key is absent or invalid
    const encodedHeader = utf8ToBase64Url(JSON.stringify(nextHeader));
    const encodedPayload = utf8ToBase64Url(JSON.stringify(nextPayload));
    const existingSig = parsed.signatureSegment ?? '';
    if (reqId === signRequestIdRef.current) {
      setToken(`${encodedHeader}.${encodedPayload}.${existingSig}`);
    }
  };

  const handleTokenChange = (nextToken: string) => {
    setToken(nextToken);
    const nextParsed = parseJwt(nextToken);
    if (nextParsed.header) {
      setHeaderText(nextParsed.headerJson);
      setHeaderError(null);
      if (nextParsed.alg && isSupportedAlgorithm(nextParsed.alg)) {
        setAlgorithm(nextParsed.alg);
      }
    } else if (!nextToken.trim()) {
      setHeaderText('');
      setHeaderError(null);
    }

    if (nextParsed.payload) {
      setPayloadText(nextParsed.payloadJson);
      setPayloadError(null);
    } else if (!nextToken.trim()) {
      setPayloadText('');
      setPayloadError(null);
    }
  };

  const handleHeaderTextChange = (nextText: string) => {
    setHeaderText(nextText);
    try {
      const obj = JSON.parse(nextText);
      if (!obj || typeof obj !== 'object' || Array.isArray(obj)) {
        setHeaderError('Header must be a valid JSON object.');
        return;
      }
      setHeaderError(null);
      if (typeof obj.alg === 'string' && isSupportedAlgorithm(obj.alg)) {
        setAlgorithm(obj.alg);
      }
      const currentPayload = parsed.payload ?? DEFAULT_HS256_PAYLOAD;
      void reSignFromObjects(obj as Record<string, unknown>, currentPayload);
    } catch {
      setHeaderError('Invalid JSON syntax in Header.');
    }
  };

  const handlePayloadTextChange = (nextText: string) => {
    setPayloadText(nextText);
    try {
      const obj = JSON.parse(nextText);
      if (!obj || typeof obj !== 'object' || Array.isArray(obj)) {
        setPayloadError('Payload must be a valid JSON object.');
        return;
      }
      setPayloadError(null);
      const currentHeader = parsed.header ?? { alg: algorithm, typ: 'JWT' };
      void reSignFromObjects(currentHeader, obj as Record<string, unknown>);
    } catch {
      setPayloadError('Invalid JSON syntax in Payload.');
    }
  };

  const handleAlgorithmChange = (nextAlg: JwtAlgorithm) => {
    setAlgorithm(nextAlg);
    const currentHeader: Record<string, unknown> = {
      ...(parsed.header ?? { typ: 'JWT' }),
      alg: nextAlg,
    };
    const currentPayload = parsed.payload ?? DEFAULT_HS256_PAYLOAD;
    setHeaderText(JSON.stringify(currentHeader, null, 2));
    setHeaderError(null);
    void reSignFromObjects(currentHeader, currentPayload);
  };

  const handleGenerateKeyPairForCurrentAlg = async () => {
    const targetAlg =
      parsed.alg && isSupportedAlgorithm(parsed.alg) && isAsymmetricAlgorithm(parsed.alg)
        ? parsed.alg
        : isAsymmetricAlgorithm(algorithm)
          ? algorithm
          : 'RS256';
    setIsGeneratingKey(true);
    try {
      const generated = await generateAsymmetricKeyPair(targetAlg, 2048);
      setAlgorithm(targetAlg);
      setPublicKey(generated.publicPem);
      setPrivateKey(generated.privatePem);
      const nextHeader: Record<string, unknown> = {
        ...(parsed.header ?? { typ: 'JWT' }),
        alg: targetAlg,
        kid: generated.kid,
      };
      const nextPayload = parsed.payload ?? DEFAULT_HS256_PAYLOAD;
      setHeaderText(JSON.stringify(nextHeader, null, 2));
      setHeaderError(null);
      await reSignFromObjects(nextHeader, nextPayload, {
        privateKey: generated.privatePem,
      });
    } finally {
      setIsGeneratingKey(false);
    }
  };

  const handleGenerateRandomSecret = () => {
    const freshSecret = generateRandomSecret(32);
    setSecret(freshSecret);
    setSecretIsBase64Url(true);
    const currentHeader = parsed.header ?? { alg: algorithm, typ: 'JWT' };
    const currentPayload = parsed.payload ?? DEFAULT_HS256_PAYLOAD;
    void reSignFromObjects(currentHeader, currentPayload, {
      secret: freshSecret,
      secretIsBase64Url: true,
    });
  };

  const handleLoadPreset = async (preset: 'hs256' | 'rs256' | 'es256' | 'expired') => {
    const nowSec = Math.floor(Date.now() / 1000);
    if (preset === 'hs256') {
      setAlgorithm('HS256');
      setSecret(DEFAULT_HS256_SECRET);
      setSecretIsBase64Url(false);
      setHeaderText(INITIAL_HEADER_JSON);
      setPayloadText(INITIAL_PAYLOAD_JSON);
      setHeaderError(null);
      setPayloadError(null);
      const signed = await signJwt({
        header: DEFAULT_HS256_HEADER,
        payload: DEFAULT_HS256_PAYLOAD,
        secret: DEFAULT_HS256_SECRET,
      });
      setToken(signed);
      return;
    }

    if (preset === 'expired') {
      const expiredPayload = {
        sub: 'usr_expired_01',
        name: 'Alex Morgan',
        role: 'auditor',
        iat: nowSec - 7200,
        exp: nowSec - 3600,
      };
      setAlgorithm('HS256');
      setSecret(DEFAULT_HS256_SECRET);
      setSecretIsBase64Url(false);
      setHeaderText(INITIAL_HEADER_JSON);
      setPayloadText(JSON.stringify(expiredPayload, null, 2));
      setHeaderError(null);
      setPayloadError(null);
      const signed = await signJwt({
        header: DEFAULT_HS256_HEADER,
        payload: expiredPayload,
        secret: DEFAULT_HS256_SECRET,
      });
      setToken(signed);
      return;
    }

    const asymAlg: JwtAlgorithm = preset === 'rs256' ? 'RS256' : 'ES256';
    setIsGeneratingKey(true);
    try {
      const generated = await generateAsymmetricKeyPair(asymAlg, 2048);
      const nextHeader = { alg: asymAlg, typ: 'JWT', kid: generated.kid };
      const nextPayload = {
        iss: 'https://auth.local.dev',
        sub: 'svc_gateway_09',
        aud: 'internal-api',
        iat: nowSec,
        exp: nowSec + 3600,
      };
      setAlgorithm(asymAlg);
      setPublicKey(generated.publicPem);
      setPrivateKey(generated.privatePem);
      setHeaderText(JSON.stringify(nextHeader, null, 2));
      setPayloadText(JSON.stringify(nextPayload, null, 2));
      setHeaderError(null);
      setPayloadError(null);
      const signed = await signJwt({
        header: nextHeader,
        payload: nextPayload,
        privateKey: generated.privatePem,
      });
      setToken(signed);
    } finally {
      setIsGeneratingKey(false);
    }
  };

  const handleQuickClaimAction = (action: 'iat_now' | 'exp_1h') => {
    const nowSec = Math.floor(Date.now() / 1000);
    const currentPayload: Record<string, unknown> = {
      ...(parsed.payload ?? DEFAULT_HS256_PAYLOAD),
    };
    if (action === 'iat_now') {
      currentPayload.iat = nowSec;
    } else {
      currentPayload.exp = nowSec + 3600;
    }
    setPayloadText(JSON.stringify(currentPayload, null, 2));
    setPayloadError(null);
    const currentHeader = parsed.header ?? { alg: algorithm, typ: 'JWT' };
    void reSignFromObjects(currentHeader, currentPayload);
  };

  const handleOpenFromEncoder = (transfer: TransferToDebuggerPayload) => {
    setAlgorithm(transfer.algorithm);
    if (transfer.secret !== undefined) setSecret(transfer.secret);
    if (transfer.secretIsBase64Url !== undefined) {
      setSecretIsBase64Url(transfer.secretIsBase64Url);
    }
    if (transfer.publicKey !== undefined) setPublicKey(transfer.publicKey);
    if (transfer.privateKey !== undefined) setPrivateKey(transfer.privateKey);
    handleTokenChange(transfer.token);
    setActiveView('debugger');
  };

  const handleUseKeyFromWorkbench = (params: {
    algorithm?: JwtAlgorithm;
    secret?: string;
    secretIsBase64Url?: boolean;
    publicKey?: string;
    privateKey?: string;
  }) => {
    if (params.algorithm) setAlgorithm(params.algorithm);
    if (params.secret !== undefined) setSecret(params.secret);
    if (params.secretIsBase64Url !== undefined) {
      setSecretIsBase64Url(params.secretIsBase64Url);
    }
    if (params.publicKey !== undefined) setPublicKey(params.publicKey);
    if (params.privateKey !== undefined) setPrivateKey(params.privateKey);
    setActiveView('debugger');
  };

  const handleResignCurrentToken = () => {
    const currentHeader = parsed.header ?? { alg: algorithm, typ: 'JWT' };
    const currentPayload = parsed.payload ?? DEFAULT_HS256_PAYLOAD;
    void reSignFromObjects(currentHeader, currentPayload);
  };

  return (
    <div className="min-h-screen flex flex-col bg-slate-50 dark:bg-[#0B1120] text-slate-900 dark:text-slate-100 transition-colors">
      <TopBar
        activeView={activeView}
        onSelectView={setActiveView}
        onGenerateToken={() => setActiveView('encoder')}
      />

      <main className="flex-1 w-full max-w-[1360px] mx-auto px-4 sm:px-6 py-6 sm:py-8">
        {activeView === 'debugger' && (
          <DebuggerView
            token={token}
            onTokenChange={handleTokenChange}
            parsed={parsed}
            headerText={headerText}
            payloadText={payloadText}
            headerError={headerError}
            payloadError={payloadError}
            onHeaderTextChange={handleHeaderTextChange}
            onPayloadTextChange={handlePayloadTextChange}
            algorithm={algorithm}
            onAlgorithmChange={handleAlgorithmChange}
            secret={secret}
            onSecretChange={setSecret}
            secretIsBase64Url={secretIsBase64Url}
            onSecretIsBase64UrlChange={setSecretIsBase64Url}
            publicKey={publicKey}
            onPublicKeyChange={setPublicKey}
            privateKey={privateKey}
            onPrivateKeyChange={setPrivateKey}
            verification={verification}
            temporal={temporal}
            isGeneratingKey={isGeneratingKey}
            onGenerateKeyPairForCurrentAlg={handleGenerateKeyPairForCurrentAlg}
            onGenerateRandomSecret={handleGenerateRandomSecret}
            onResignCurrentToken={handleResignCurrentToken}
            onLoadPreset={handleLoadPreset}
            onQuickClaimAction={handleQuickClaimAction}
            darkMode={darkMode}
            onToggleDarkMode={() => setDarkMode((prev) => !prev)}
          />
        )}

        {activeView === 'encoder' && (
          <EncoderView onOpenInDebugger={handleOpenFromEncoder} />
        )}

        {activeView === 'keys' && (
          <KeysJwksView onUseKeyInDebugger={handleUseKeyFromWorkbench} />
        )}

        {activeView === 'reference' && <ReferenceView />}
      </main>

      <footer className="border-t border-slate-200 dark:border-slate-800 bg-white/70 dark:bg-[#0F172A]/70">
        <div className="max-w-[1360px] mx-auto px-4 sm:px-6 py-4 flex flex-wrap items-center justify-between gap-2 text-xs text-slate-500 dark:text-slate-400">
          <span>
            JWT Local · 100% client-side decoding, signing, and verification via Web Crypto API.
          </span>
          <span>No tokens or keys are transmitted over the network.</span>
        </div>
      </footer>
    </div>
  );
}
