# hush-messenger

Hush is a simple web messenger with end-to-end encryption. It also has a built-in AI helper, Hush Assistant.

- App folder: `hush-messenger/`
- Live app: https://hush-messenger-tkf9g3.freebuff.site/

Messages are encrypted in the browser with Web Crypto (ECDH P-256, HKDF-SHA-256, AES-256-GCM).
The server stores only ciphertext, public keys, and an encrypted backup of each private key.

## Files

| Path | Purpose |
| --- | --- |
| `hush-messenger/server.js` | Node server (Express + ws, JSON file storage). Serves the app, accounts, messages, sign-in security, and the assistant. |
| `hush-messenger/security.js` | Shared helpers for authenticator codes (TOTP) and passkeys (WebAuthn). Works in Node 22 and Cloudflare Workers. |
| `hush-messenger/security-routes.js` | API routes for passkeys, authenticator codes, and two-factor sign-in. |
| `hush-messenger/worker.js` | Cloudflare Worker version (Freebuff Sites): API, D1 storage, sign-in security, realtime tickets, static assets. |
| `hush-messenger/public/` | Browser app (HTML, CSS, crypto, UI, realtime client, sign-in security helpers). |
| `hush-messenger/freebuff-realtime/` | Realtime helper for the Worker version (local test setup only). |
| `hush-messenger/freebuff-site.json` | Freebuff Sites deploy manifest. |
| `hush-messenger/wrangler.jsonc` | Local Worker test config for `wrangler dev`. |
| `hush-messenger/package.json` | Scripts and dependencies. |
| `render.yaml` | Render blueprint: deploy this repo as a free Node web service. |

## Run the Node server

    cd hush-messenger
    npm install
    npm start        # http://localhost:3000

Settings (all optional):

- `PORT` (default 3000), `HOST` (default 0.0.0.0), `DATA_DIR` (default `./data`)
- `GROQ_API_KEY`: if set, the assistant uses Groq first. `GROQ_MODEL` overrides the model.
- With no key, the assistant uses free keyless AI providers. They need no key and have fair-use limits.

## Sign-in and security

- Passphrase rules on sign-up: 8 or more characters, one lowercase letter, one uppercase letter, one number, and one symbol.
- Three sign-in methods: passphrase, passkey (fingerprint, face, or screen lock), and a 6-digit code from an authenticator app.
- With two-factor sign-in off, any one method is enough.
- In Account security (shield button in the sidebar), a user can add passkeys, set up an authenticator app, and turn on two-factor sign-in.
- With two-factor sign-in on, any two different methods are needed. Two-factor needs at least two methods set up first. If one is removed, two-factor turns off when fewer than two remain.
- The passphrase still encrypts the private key. After a passkey or authenticator sign-in in a new browser, the app asks for the passphrase once to unlock messages. The server never sees the passphrase.
- Authenticator secret and passkeys are stored in the server data file (`server.js`) or the D1 database (`worker.js`). Sign-in tickets last 5 minutes and can be used one time.

The sign-in methods work in both versions: the Node server (`server.js`) and the Cloudflare Worker (`worker.js`). Both use the shared helpers in `security.js`.

## Hush Assistant

- Built-in contact `hush-bot` ("Hush Assistant") in every account.
- Its chat is not end-to-end encrypted. History stays in the browser only.
- Server route: `POST /api/assistant`.

## Hosting from GitHub

GitHub Pages serves static files only. Hush needs a server for accounts, message relay, and the assistant, so it cannot run on GitHub Pages alone.

Deploy this GitHub repo on Render (free plan):

1. Sign in at https://render.com with your GitHub account.
2. Select "New" then "Blueprint".
3. Pick the repo `Moneshteja/hush-messenger`. Render reads `render.yaml`.
4. Select "Apply". Render builds and starts the app from the `hush-messenger` folder.
5. Open the web service URL that Render gives you. It looks like `https://hush-messenger-xxxx.onrender.com`.

Note: the free plan has no permanent disk. Accounts and messages are kept in `data/db.json`, so they can reset when Render restarts or redeploys the app. Add a paid disk with `DATA_DIR=/var/data` or use a real database for long-term use. The free service also sleeps after 15 minutes with no traffic; the first visit after that is slow. Passkeys are tied to the site address, so they only work on the address where they were added.

Or deploy the Cloudflare Worker (`worker.js`) to Freebuff Sites with D1 storage. That is the live app above.

## Limits

No forward secrecy, attachments, group chats, or key rotation yet.
