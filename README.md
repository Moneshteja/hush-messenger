# hush-messenger

Hush is a simple web messenger with end-to-end encryption. It also has a built-in AI helper, Hush Assistant.

- App folder: `hush-messenger/`
- Live app: https://hush-messenger-tkf9g3.freebuff.site/

Messages are encrypted in the browser with Web Crypto (ECDH P-256, HKDF-SHA-256, AES-256-GCM).
The server stores only ciphertext, public keys, and an encrypted backup of each private key.

## Files

| Path | Purpose |
| --- | --- |
| `hush-messenger/server.js` | Node server (Express + ws, JSON file storage). Serves the app, accounts, messages, and the assistant. |
| `hush-messenger/worker.js` | Cloudflare Worker version: API, D1 storage, realtime tickets, static assets. |
| `hush-messenger/public/` | Browser app (HTML, CSS, crypto, UI, realtime client). |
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

Note: the free plan has no permanent disk. Accounts and messages are kept in `data/db.json`, so they can reset when Render restarts or redeploys the app. Add a paid disk with `DATA_DIR=/var/data` or use a real database for long-term use. The free service also sleeps after 15 minutes with no traffic; the first visit after that is slow.

Or deploy `worker.js` to Cloudflare Workers with D1 storage.

## Limits

No forward secrecy, attachments, group chats, or key rotation yet.
