# hush-messenger

Hush is a simple web messenger with end-to-end encryption. It also has a built-in AI helper, Hush Assistant.

- App folder: `hush-messenger/`
- Live app: https://hush-messenger-tkf9g3.freebuff.site/

Text and files are encrypted in the browser. Messages use ECDH P-256, HKDF-SHA-256, and AES-256-GCM. Each file gets its own random AES-256-GCM key. The file key travels inside the encrypted message. The server stores only ciphertext, public keys, an encrypted backup of each private key, and basic metadata (sender, recipient, time, size).

## Files

| Path | Purpose |
| --- | --- |
| `hush-messenger/server.js` | Node server (Express + ws, JSON file storage). Serves the app, accounts, messages, sign-in security, and the assistant. |
| `hush-messenger/security.js` | Shared helpers for authenticator codes (TOTP) and passkeys (WebAuthn). Works in Node 22 and Cloudflare Workers. |
| `hush-messenger/security-routes.js` | API routes for passkeys, authenticator codes, and two-factor sign-in. |
| `hush-messenger/worker.js` | Cloudflare Worker version (Freebuff Sites): API, D1 storage, R2 file storage, sign-in security, owner/admin tools, realtime tickets, static assets. |
| `hush-messenger/public/` | Browser app (HTML, CSS, crypto, UI, realtime client, sign-in security helpers). |
| `hush-messenger/freebuff-realtime/` | Realtime helper for the Worker version. |
| `hush-messenger/freebuff-site.json` | Freebuff Sites deploy manifest. |
| `hush-messenger/wrangler.jsonc` | Local Worker test config for `wrangler dev` (D1 + R2 bindings). |
| `hush-messenger/package.json` | Scripts and dependencies. |
| `render.yaml` | Render blueprint: deploy this repo as a free Node web service (text only, no file storage). |

## Run the Node server

    cd hush-messenger
    npm install
    npm start        # http://localhost:3000

Settings (all optional):

- `PORT` (default 3000), `HOST` (default 0.0.0.0), `DATA_DIR` (default `./data`)
- `GROQ_API_KEY`: if set, the assistant uses Groq first. `GROQ_MODEL` overrides the model.
- With no key, the assistant uses free keyless AI providers. They need no key and have fair-use limits.

The live app runs the Worker version (`worker.js`) on Freebuff Sites. Attachment upload, R2 file storage, and the owner/admin panel are in the Worker version only.

## Sign-in and security

- Passphrase rules on sign-up: 8 or more characters, one lowercase letter, one uppercase letter, one number, and one symbol.
- Three sign-in methods: passphrase, passkey (fingerprint, face, or screen lock), and a 6-digit code from an authenticator app.
- With two-factor sign-in off, any one method is enough.
- In Account security (shield button in the sidebar), a user can add passkeys, set up an authenticator app, and turn on two-factor sign-in.
- With two-factor sign-in on, any two different methods are needed. Two-factor needs at least two methods set up first. If one is removed, two-factor turns off when fewer than two remain.
- The passphrase still encrypts the private key. After a passkey or authenticator sign-in in a new browser, the app asks for the passphrase once to unlock messages. The server never sees the passphrase.
- Authenticator secret and passkeys are stored in the server data file (`server.js`) or the D1 database (`worker.js`). Sign-in tickets last 5 minutes and can be used one time.

The sign-in methods work in both versions: the Node server (`server.js`) and the Cloudflare Worker (`worker.js`). Both use the shared helpers in `security.js`.

## Encrypted attachments

- In an encrypted chat, use the paperclip button, drag and drop files on the chat, or paste a file or image from the clipboard.
- Up to 10 files per message. Each file can be up to 25 MB.
- Each file is encrypted in the browser with a fresh AES-256-GCM key and a random IV before upload. The key and IV go inside the end-to-end encrypted message, so the server never has the key and cannot read the file.
- The Worker stores the ciphertext bytes in the R2 bucket `FILES` (binding `env.FILES`) under `attachments/<id>`. D1 stores only the attachment id, owner, size, time, and which users may download it.
- Files are private until they are sent. After the message is sent, only the sender and the recipient can download them.
- Images, video, and audio show inline. Click an image to open it larger. Other files show a file card with a Save button.
- When a user is removed, their files are deleted from R2 and their messages are deleted from D1.
- Limits: 25 MB per file, 10 files per message. Text messages can also have 4,000 characters.

## Owner and admins

- The first account that registers on a server becomes the owner. On the live app, that is the first account you created.
- The owner and admins see an Admin button (people icon) in the sidebar. It opens the Admin panel with a tab-like dialog.
- Admin panel: user count, message count, encrypted file count, total file storage, and the list of users with their role, join date, message count, and file count.
- Owner and admins can:
  - Make a member an admin, or remove an admin role.
  - Remove a member (or another admin) with all of their messages, files, and sessions.
  - Change their own username. If the new name belongs to another account, that account is removed first. Messages move to the new name. Old messages stay readable for both sides: new messages bind their encryption to the two public keys, and old messages use a saved list of old usernames.
- Admins have the same tools as the owner, with one rule: no admin can remove, demote, or take the owner's username. Only the owner account is protected this way.
- The owner can remove admins. Admins can also remove other admins. No one can remove their own account from the panel; use Sign out instead.

## Hush Assistant

- Built-in contact `hush-bot` ("Hush Assistant") in every account.
- Its chat is not end-to-end encrypted and is text only. History stays in the browser only.
- Server route: `POST /api/assistant`.

## Hosting and storage

- GitHub Pages serves static files only. It cannot run the Hush server, accounts, realtime messages, or the assistant.
- A GitHub repository is not a good place for live user data. Each write is a commit, the repo is readable by anyone with access, and GitHub has file size and rate limits. It cannot hold a live database or private media for users.
- Vercel can run a server, but it needs your Vercel sign-in and a separate database and file store for accounts and media.
- The current live app uses Freebuff Sites: a Cloudflare Worker with D1 for accounts, messages, and metadata, and R2 for encrypted files. No Freebuff or Cloudflare sign-in is needed to use Hush.
- The server keeps only ciphertext and metadata. It never stores passphrases, private keys, message text, or file keys. The owner account list and counts are in the Admin panel; the raw storage can only be opened by the account that owns the hosting project.

To run the Worker locally:

    npm install
    node_modules/.bin/wrangler dev --local -c wrangler.jsonc

The local config binds D1 (`DB`) and R2 (`FILES`). Local data stays in `.wrangler/`. Live data is not copied to your machine.

## Limits

No forward secrecy, group chats, voice or video calls, channels, read receipts, or key rotation yet. Attachments are capped at 25 MB each and 10 per message. The Node server version has no attachment storage or admin panel.
