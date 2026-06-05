# @nexus/auth-sdk

> A small TypeScript SDK that plugs your app into **Nexus CAS** — our centralized auth server — without you having to hand-roll OAuth2, PKCE, and JWT crypto yourself.

No dependencies. Just native `fetch` and the Web Crypto API. Works in the browser and Node.

---

## What is this?

This is part of the **Nexus ecosystem**. The idea is simple:

- **Nexus CAS** is the auth server. It owns logins, sessions, credentials, and signs identity tokens with RS256.
- **Your app** (React/Vite frontend, Express backend, whatever) shouldn't reimplement all of that.
- **This SDK** sits in the middle and handles the boring security handshake stuff for you.

You create a `NexusAuthClient`, call a few methods, and you're talking to CAS properly.

---

## How it works

OAuth2 Authorization Code Flow with PKCE, end to end:

```
+------------------+          1. Redirect with PKCE          +------------------------+
|   User Browser   | --------------------------------------> |  Nexus CAS Auth Server |
|    & Your SDK    | <-------------------------------------- |   (Validates User)     |
+------------------+         2. Auth Code Redirect           +------------------------+
         |                                                               ^
         | 3. Exchange Code + Verifier                                   |
         +---------------------------------------------------------------+
         | 4. Returns Access, Refresh & ID Tokens (Signed with RS256)   |
         v
+------------------+          5. Local JWKS Verification     +------------------------+
|  SDK Cryptographic | ------------------------------------> | /.well-known/jwks.json |
|   Validation     | <-------------------------------------- |  (Public Key Stream)   |
+------------------+                                         +------------------------+
```

**The three main moves:**

1. **`handleAuthorizeCall`** — Generates random `state` (CSRF protection) and PKCE verifier/challenge, saves them to session storage, and sends the user to the CAS login page.

2. **`handleCallback`** — CAS redirects back with a short-lived auth code. The SDK grabs it, pulls the saved verifier, hits the token endpoint, and stores your tokens.

3. **`handleOIDC`** — Downloads public keys from `/.well-known/jwks.json`, verifies the ID token signature locally with RS256, and checks issuer/audience/nonce. No extra round trip to the database.

---

## Why I built it this way

- **Zero deps** — Didn't want to pull in half of npm for something `crypto.subtle` already does.
- **ESM + CJS** — Bundlers and Node both get what they expect (`index.mjs` / `index.js`).
- **Storage is pluggable** — Browser defaults to `sessionStorage`. On the server, pass in your own adapter (e.g. Express session) so concurrent requests don't stomp on each other.
- **Tokens verified locally** — JWKS keys get cached in memory. Signature check happens on your side, fast.
- **Refresh handled** — `getValidToken()` will rotate an expiring access token for you if a refresh token exists.

---

## Install
//Yet not published ---this line would be removed when it get publised.
```bash
npm install @nexus/auth-sdk 
```

---

## Usage

### Frontend (React / Vite)

Public client — no secret in the browser, PKCE does the heavy lifting:

```typescript
import { NexusAuthClient } from '@nexus/auth-sdk';

export const auth = new NexusAuthClient({
  clientId: 'nexus_spa_client_abc123',
  clientSecret: null,
  casBaseUrl: 'https://cas.yourdomain.com',
  redirectUri: 'https://myapp.com/auth/callback',
  tokenEndpointAuthMethod: 'post',
  clientType: 'public',
  scopes: ['openid', 'profile', 'email'],
  jwksUri: null, // defaults to ${casBaseUrl}/.well-known/jwks.json
});

// Start login — redirects the browser
await auth.handleAuthorizeCall();
```

On your callback page:

```typescript
const tokenData = await auth.handleCallback(window.location.href);
const user = await auth.handleOIDC(tokenData.id_token!);
```

### Backend (Express / Node)

Confidential client — secret stays on the server, session storage keeps state per request:

```typescript
import { NexusAuthClient } from '@nexus/auth-sdk';

app.get('/auth/callback', async (req, res) => {
  const currentUrl = `${req.protocol}://${req.get('host')}${req.originalUrl}`;

  const serverAuth = new NexusAuthClient({
    clientId: 'nexus_server_backend_xyz789',
    clientSecret: process.env.NEXUS_CLIENT_SECRET!,
    casBaseUrl: 'https://cas.yourdomain.com',
    redirectUri: 'https://api.yourdomain.com/auth/callback',
    tokenEndpointAuthMethod: 'secret',
    clientType: 'confidential',
    scopes: ['openid', 'email'],
    storageSession: {
      getItem: (key) => req.session?.[key] ?? null,
      setItem: (key, value) => { if (req.session) req.session[key] = value; },
      removeItem: (key) => { if (req.session) delete req.session[key]; },
    },
  });

  try {
    const tokenData = await serverAuth.handleCallback(currentUrl);
    const user = await serverAuth.handleOIDC(tokenData.id_token!);
    res.json({ message: 'you\'re in', user });
  } catch (err) {
    res.status(401).send(`nope: ${(err as Error).message}`);
  }
});
```

---

## Config options

Pass these into `new NexusAuthClient({ ... })`:

- `clientId` — your registered client ID on CAS
- `clientSecret` — `null` for public clients, env var on the server for confidential ones
- `casBaseUrl` — where Nexus CAS lives
- `redirectUri` — must match what you registered
- `tokenEndpointAuthMethod` — `'post'` (secret in body) or `'secret'` (Basic Auth header)
- `clientType` — `'public'` (PKCE) or `'confidential'` (needs secret)
- `scopes` — `['openid', 'profile', 'email']` or whatever you need
- `storageSession` — optional; hook up your own get/set/remove if you're not in a browser
- `jwksUri` — optional override; defaults to CAS `/.well-known/jwks.json`

---

## What's on the client

The stuff you'll actually call:

**Login flow**
- `handleAuthorizeCall()` — start login, redirect to CAS
- `getAuthorizeUrl(...)` — build the URL yourself if you don't want an auto-redirect
- `handleCallback(url)` — finish login on the callback route

**Tokens**
- `handleCodeTokenCall(code, verifier?)` — exchange auth code for tokens
- `handleRefreshTokenCall(refreshToken)` — get new tokens from a refresh token
- `handleClientTokenCall(scopes)` — client credentials grant (M2M)
- `getValidToken()` — grab a usable access token, refreshes if it's about to expire

**Identity & logout**
- `handleOIDC(idToken)` — verify the ID token and get user claims back
- `isAuthenticated()` — quick check if you're still logged in
- `logoutLocal()` — wipe tokens from storage
- `logout(redirectUri?)` — clear local state and redirect to CAS logout

---

## Dev setup

Clone it, install, build:

```bash
npm install
npm run build
```

Output lands in `dist/` — `index.js`, `index.mjs`, and the `.d.ts` types.

---

## License

MIT — part of the Nexus ecosystem.

Built by **Yubshan Shrestha**.
