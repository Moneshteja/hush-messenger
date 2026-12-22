# hush-messenger

Hush is a simple web messenger with end-to-end encryption.

- Live app: https://hush-messenger-tkf9g3.freebuff.site/
- App folder: `hush-messenger/`

Messages are encrypted in the browser with Web Crypto (ECDH P-256, HKDF-SHA-256, AES-256-GCM).
The server stores only ciphertext, public keys, and an encrypted backup of each private key.
The deployed Worker uses D1 for storage and Freebuff Sites realtime rooms for live delivery.

## Files

| Path | Purpose |
| --- | --- |
| `hush-messenger/worker.js` | Cloudflare Worker: API, D1 storage, realtime tickets, static assets |
| `hush-messenger/public/` | Browser app (HTML, CSS, crypto, UI, realtime client) |
| `hush-messenger/freebuff-realtime/server.js` | Server helper for realtime tickets and publishes |
| `hush-messenger/freebuff-site.json` | Freebuff Sites deploy manifest |
| `hush-messenger/server.js` | Local Node server (Express + ws, JSON file storage) |

## Local development

The Node server needs no cloud setup. Live delivery uses polling there.

    cd hush-messenger
    npm install
    npm start        # http://localhost:3000

## Limits

No forward secrecy, attachments, or group chats yet.
