# Build prompt: Hush Messenger (with attachments and owner/admin tools)

Build a complete, working web messenger called **Hush**. It must run with one command and work in a desktop browser, with a smooth, Telegram-style chat UI.

## Core idea

Hush is a one-to-one chat app with end-to-end encryption and encrypted file sharing. The server never sees message text, files, file keys, or passphrases. It stores only ciphertext, public keys, an encrypted backup of each private key, and basic metadata (sender, recipient, time, size). It also has a built-in AI helper called **Hush Assistant**.

## Tech stack

- Backend: Node.js 22, Express 5, `ws` for WebSocket realtime. Use JSON file storage in `data/db.json`. Keep the code small and readable, with no build step.
- Frontend: plain HTML, CSS, and ES modules. No framework, no bundler.
- Use Web Crypto, WebAuthn, and the WebSocket API in the browser.
- Passkeys (WebAuthn) and authenticator codes (TOTP) must work in Node 22 without extra native dependencies. Write the needed CBOR/WebAuthn checks and TOTP math with Node `crypto`. You may use `express` and `ws` only.
- Serve the frontend static files from `public/`.

## Accounts and sign-in

1. Sign up with a username and passphrase.
2. Passphrase rules on sign up: at least 8 characters, at least one lowercase letter, one uppercase letter, one number, and one symbol. Show a live checklist of the rules while typing. Reject weak passphrases on the server too.
3. On sign up, the browser makes an ECDH P-256 key pair. The private key is encrypted with a key derived from the passphrase, and only the encrypted private key and public key go to the server.
4. Passphrase sign-in must unlock the private key in any browser.
5. Add these sign-in methods: passphrase, passkey (fingerprint, face, or screen lock), and a 6-digit code from an authenticator app.

### Sign-in security rules

- With two-factor sign-in off, any one method is enough.
- In an **Account security** dialog (shield button in the sidebar), the user can add a passkey, set up an authenticator app (show a secret and a QR or manual entry), and turn two-factor sign-in on or off.
- Two-factor sign-in needs at least two different methods set up first. If one method is removed so fewer than two remain, turn two-factor off.
- With two-factor sign-in on, the user must complete any two different methods. The first method gives a short-lived, one-time ticket (5 minutes). The second method uses that ticket to finish sign-in.
- A passkey or authenticator sign-in in a new browser does not have the passphrase. The app must ask for the passphrase once after sign-in to unlock the private key and show messages. The server must never see the passphrase. If the wrong passphrase is given, show an error and let the user try again.
- Passkeys are tied to the site address. The WebAuthn relying party ID must use the request host.
- Store the authenticator secret and passkeys on the server. Never put the authenticator secret in the browser after setup.

## Messaging

- A user can add a contact by username. Each account has a list of contacts.
- Text messages are encrypted in the browser with Web Crypto: ECDH P-256 for the shared secret, HKDF-SHA-256 to derive a key, and AES-256-GCM for the message. Each message has a random IV. The server stores only ciphertext, IV, sender, recipient, and time.
- Messages arrive in real time over WebSocket or Server-Sent Events. Show messages newest at the bottom, with sender name and time. Keep messages in the server so history loads on sign-in and is decrypted in the browser.
- Bind the message id, sender, and recipient to the ciphertext as authenticated data, so the server cannot move a message to another chat.
- Group nearby messages from the same person, add date separators (Today, Yesterday, dates), and show unread badges in the conversation list.
- Show clear states: no contact selected, empty chat, loading, and errors.

## Encrypted attachments (required)

- Any kind of file can be sent in an encrypted chat: images, video, audio, PDFs, archives, documents, and other data.
- Limit: up to 10 files per message, each up to 25 MB. Show a clear error when a file is too large or empty.
- Each file gets its own fresh AES-256-GCM key and random IV. Encrypt the file bytes in the browser before upload. Put the file key, IV, file name, and type only inside the end-to-end encrypted message payload. The server must never receive the file key or the file name/type in readable form.
- Upload only ciphertext bytes to the server. Store the ciphertext in object storage (for example an R2 bucket or a files table), not in the repo. The server stores only the attachment id, owner, size, upload time, and which users may download it.
- Access rule: before the message is sent, only the uploader can download the file. After the message is sent, only the sender and the recipient can download it. Other signed-in users get 404. A user cannot attach a file they did not upload. Remove access and delete files when the owner account is removed or a user is removed.
- Composer: add a paperclip button, a hidden multi-file input, a row of pending file chips with name, size, preview, and a remove button. Also support drag and drop on the chat, and paste from the clipboard. Clear pending files when switching chats. Files work only in encrypted chats; the assistant chat is text only.
- Show upload progress text (for example "Encrypting and uploading file 1 of 2…"). Keep the text and files together in one message, and allow sending files with no text.
- Display: images, video, and audio show inline in the message bubble with Save buttons. Images open in a full-screen lightbox with Save and Close. Other files show a file card with extension badge, name, size, and Save button. Use blob URLs made from decrypted bytes. Only show known safe image, video, and audio types inline. Treat everything else (including HTML and SVG) as a download.
- Sidebar preview: show "Photo", "Video", "Audio", or "File: name" when there is no text.

## Chat UI (Telegram-style and smooth)

- Sidebar: brand, new chat by username, conversation list with avatar initials, name, last message preview, time, and unread badge, then the current user bar with shield (Account security), people (Admin panel, owner/admin only), and lock (sign out).
- Chat: header with avatar, peer name, "End-to-end encrypted" note, and Verify keys. Message bubbles with rounded corners, sent bubbles dark, received bubbles light, grouped message corners, timestamps, and date separators.
- Composer: auto-growing textarea, paperclip, Enter to send, Shift + Enter for a new line, draft text kept per chat.
- Motion: small, quick animations for new messages, dialog open, and hover states. Do not overdo it.
- Work on narrow screens: one pane at a time with a back button. Use plain HTML, CSS, and ES modules, with no build step.

## Hush Assistant

- Every account gets a built-in contact `hush-bot` named "Hush Assistant".
- The assistant chat is not end-to-end encrypted and is text only. Say so clearly in the chat. Store its history only in the browser (`localStorage` or memory), not on the server.
- Server route: `POST /api/assistant` with `{ messages }`, returning `{ reply }`.
- If the environment variable `GROQ_API_KEY` is set, use Groq first (`GROQ_MODEL` can override the model). With no key, use a free keyless AI provider, with a simple local fallback reply if the network call fails.
- Never send secrets to the browser. Never require an API key to run the app.

## Owner and admin tools (required)

- Roles: `owner`, `admin`, `member`. The first account that registers becomes the owner. All later accounts start as members.
- Each account has a role on the server. The role is returned by sign-up, sign-in, and `GET /api/me`. Public profiles must not expose private data.
- The owner and admins see an **Admin** button in the sidebar. It opens an Admin panel (a tab-like dialog) with a dashboard and actions. Members must get 403 from every admin route.
- Dashboard: total users, total messages, total encrypted files, total file storage, and a list of users. Each user row shows username, role badge, join date, message count, file count, and action buttons.
- Owner and admin powers (same for both):
  - Make a member an admin by username.
  - Remove an admin role from an admin.
  - Remove a user by username. This deletes the account, its sessions, its messages, its sign-in security data, and its files from object storage.
- Owner and admin powers, rename:
  - Change their own username to any valid username.
  - If the new username already belongs to another account, remove that account first (with its messages and files), then rename. Return the removed username.
  - Update every reference: users, sessions, messages (`from_user` and `to_user`), security, sign-in tickets, sign-up challenges, attachment owner and access rows. The staff member keeps their session and role. Messages appear under the new username for both sides. The bot chat history key moves to the new name in the browser.
- Old messages must stay readable after a username change, for both people. Bind each new message key and authenticated data to the two public keys, not to the usernames. Keep a list of old usernames (rename aliases, returned with the message list) and fall back to the old username-based key and data when opening messages made before this format, so earlier messages still open after one or more renames. Other users' open chats must move to the new name on their next sync, without leaving an old conversation behind.
- Protection rule: no admin can remove, demote, or take the owner's username. The owner account can never be removed. The owner can remove admins. Admins can remove other admins. No one can remove their own account from the panel.
- Frontend: show a confirm dialog before removing a user. If a rename target is taken, warn that the existing account will be removed and ask first. Refresh the dashboard and the chat list after each action. Show clear messages for success and errors.

## API outline

- `POST /api/signup` and `POST /api/login` (login returns a session token, the role, and the encrypted private key data)
- Sign-in methods: begin and finish routes for passkey sign-in and passkey registration, an authenticator login route, and setup, enable, and disable routes for authenticator codes
- `GET /api/security`, `POST /api/security/twofactor`
- `GET /api/auth/params` (returns whether two-factor is on and which methods exist)
- Contacts, messages list and send, realtime stream, `POST /api/assistant`
- Attachments: `POST /api/attachments/:id` with raw ciphertext bytes, `GET /api/attachments/:id` returning raw ciphertext bytes. Sign-in required. Check ownership/access on every request.
- Admin: `GET /api/admin/overview`, `POST /api/admin/rename`, `POST /api/admin/users/remove`, `POST /api/admin/admins/add`, `POST /api/admin/admins/remove`. Staff-only (owner or admin), 403 for everyone else.
- `GET /api/health` returns `{ ok: true }`
- Use bearer session tokens. Return clear JSON errors with the right status codes (400, 401, 403, 404, 409).
- Validate all inputs on the server. Hash stored passwords or passphrase verifiers with a salt. Do not store plaintext passphrases. Check same-origin on POST routes. Set a strict Content-Security-Policy that allows `blob:` for images and media.
- Attachment uploads need a larger body limit than JSON routes. Keep JSON routes at about 100 KB.

## Storage and hosting

- Accounts, messages, attachment metadata, access rows, roles, and security data go in the database (D1 for the Worker version, JSON file for the Node version).
- Encrypted file bytes go in object storage (R2 bucket `FILES` in the Worker version).
- Do not use a GitHub repository as the live database or file store. Each write is a commit, a repo is readable by anyone with access, and GitHub has file size and rate limits. GitHub Pages is static only and cannot run Hush.
- Host the app on a free managed platform that runs the server and gives a database plus file storage. The current live app uses a Cloudflare Worker on Freebuff Sites with D1 and R2. Vercel is possible only with the user's Vercel sign-in plus a separate database and file store.
- No hosting or storage account is needed for end users. They only create a Hush account and sign in.
- `npm install && npm start` must serve the Node app on `http://localhost:3000`. Support `PORT`, `HOST`, `DATA_DIR`, and a file storage directory setting.
- Add a short `README.md` with run steps, passphrase rules, sign-in methods, attachments, owner/admin rules, storage design, and known limits.
- Do not commit a real API key or real user data.

## Limits (do not build these)

No forward secrecy, group chats, voice or video calls, channels, read receipts, or key rotation. Do not add extra pages, analytics, or sign-in with outside accounts. Attachment limit: 25 MB per file and 10 files per message.

## Done means

- `npm start` runs with no errors.
- I can sign up, see the passphrase rule checklist, add a second account as a contact, and send text messages both ways in two browser windows. The server data file and database show only ciphertext for those messages.
- I can send image, video, audio, and other files. The receiver sees images, video, and audio inline and can save files. Downloading the raw stored file gives bytes that are not readable without the key. A third account cannot download it. The server never stores file keys or readable file names.
- A user can add a passkey and an authenticator app, turn on two-factor sign-in, and sign in with any two methods. After a passkey or code sign-in in a new browser, the app asks for the passphrase once to unlock messages.
- The first account is the owner. The Admin button opens the dashboard with counts and the user list. The owner can make an admin, remove an admin, remove a user, and rename their username. Renaming to a taken name removes the holder first. An admin has the same powers but cannot remove, demote, or take the owner's username. Members cannot open the Admin panel. Messages written before and after a rename stay readable for both sides, and the other side's chat list moves to the new name.
- Removing a user deletes their files and messages, and the other side can no longer load that file.
- Hush Assistant replies in its chat.
- Write a short test script and run it against the API to check the main routes (signup, login, rules, two-factor, passkey and code flows with test keys, messages, attachments and access control, owner/admin rules, rename and removal cleanup, assistant) and report the results.
