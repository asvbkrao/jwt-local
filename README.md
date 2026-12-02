# JWT Local

A privacy-first, 100% client-side JSON Web Token (JWT) debugger, encoder, verifier, and JWKS key workbench. All decoding, signing, verification, and key generation runs locally in your browser using the native Web Crypto API—no tokens, secrets, or private keys are ever transmitted over the network.

## Features

- **Debugger**: Color-coded JWT editor (`Header · Payload · Signature`), live bidirectional JSON editing, human-readable Claims Table with relative expiration status, automatic `Bearer ` prefix stripping, and real-time signature verification.
- **Supported Algorithms**: HMAC (`HS256`, `HS384`, `HS512`), RSASSA-PKCS1-v1_5 (`RS256`, `RS384`, `RS512`), RSA-PSS (`PS256`, `PS384`, `PS512`), and ECDSA (`ES256`, `ES384`, `ES512`).
- **Token Encoder**: Form-based builder for registered claims (`iss`, `sub`, `aud`, `jti`, `iat`, `exp`) and typed custom claims with one-click handoff to the Debugger.
- **Keys & JWKS Workbench**: Local key pair and random secret generator exporting PEM (SPKI / PKCS#8), JWK, JWKS, and RFC 7638 `kid` thumbprints, plus a JWKS JSON inspector.
- **Offline Reference**: Searchable RFC 7519 claims reference, JWS algorithm matrix, and verification checklist.

---

## Local Deployment on macOS

### Prerequisites

- **Node.js v20 or newer** (includes `npm`)
  - Check your version in Terminal:
    ```bash
    node -v
    ```
  - If not installed, install via Homebrew (`brew install node`) or download from [nodejs.org](https://nodejs.org).

### 1. Download & Unzip

Export/download the project archive and extract it to a folder on your Mac (for example, `~/jwt-local`).

### 2. Install Dependencies & Build

```bash
cd ~/jwt-local
npm install
npm run build
```

This creates a static production bundle in the `dist/` directory.

### 3. Run Locally (Loopback-Only)

Serve the production build bound strictly to `127.0.0.1` so it is only accessible from your Mac and not exposed to your local network:

```bash
npx vite preview --host 127.0.0.1 --port 4173
```

Open **http://127.0.0.1:4173** (or **http://localhost:4173**) in your browser.

> **Important:** Always serve `dist/` over `http://127.0.0.1` or `http://localhost` rather than opening `dist/index.html` directly via `file://`. Browsers require a secure context (`localhost` / `127.0.0.1`) to enable `crypto.subtle` (Web Crypto API).

### Optional: Serve `dist/` with Python (No Node Needed After Build)

Once `dist/` has been built, you can serve it anytime using macOS's built-in Python 3:

```bash
cd ~/jwt-local/dist
python3 -m http.server 4173 --bind 127.0.0.1
```

Then open **http://127.0.0.1:4173**.

---

## Development & Testing Scripts

```bash
# Start local development server on http://localhost:3000
npm run dev

# Build production bundle to dist/
npm run build

# Type-check TypeScript
npm run lint

# Run JWT & Web Crypto unit tests
npx tsx --test src/utils/jwt.test.ts
```
