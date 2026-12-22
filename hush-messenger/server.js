import express from 'express';
import { createServer } from 'node:http';
import { WebSocketServer, WebSocket } from 'ws';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createSecurity, methodInfo } from './security-routes.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const PUBLIC_DIR = path.join(__dirname, 'public');
const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, 'data');
const DB_FILE = path.join(DATA_DIR, 'db.json');
const PORT = Number(process.env.PORT) || 3000;
const HOST = process.env.HOST || '0.0.0.0';

const SESSION_TTL_MS = 7 * 24 * 60 * 60 * 1000;
const MAX_SESSIONS_PER_USER = 25;
const USERNAME_RE = /^[a-z0-9_]{3,20}$/;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const B64_RE = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;
const TOKEN_RE = /^[a-f0-9]{64}$/;

// Built-in assistant chat: open-source chat models.
// If GROQ_API_KEY is set, Groq is tried first. The free keyless providers
// below need no API key and are used when there is no key and as a fallback.
const ASSISTANT_MAX_MESSAGES = 16;
const ASSISTANT_MAX_TOTAL_CHARS = 16000;
const ASSISTANT_RATE_LIMIT = 25;
const ASSISTANT_RATE_WINDOW_MS = 10 * 60 * 1000;
const ASSISTANT_PROVIDER_TIMEOUT_MS = 20000;
const ASSISTANT_TOTAL_BUDGET_MS = 45000;
const GROQ_API_URL = 'https://api.groq.com/openai/v1/chat/completions';
const GROQ_DEFAULT_MODEL = 'llama-3.3-70b-versatile';
const KEYLESS_PROVIDERS = [
  { name: 'kilo', url: 'https://ai-gateway.kilo.ai/api/v1/chat/completions', model: 'kilo-auto/free' },
  { name: 'grexlabs', url: 'https://grexlabs.in/api/v1/chat/completions', model: 'auto:free' },
  { name: 'vlmrun', url: 'https://gateway.vlm.run/v1/openai/chat/completions', model: 'qwen/qwen3.5-0.8b' },
];

const ASSISTANT_PROMPT = `You are Hush Assistant, the friendly built-in helper inside Hush, a private messenger web app.

About Hush:
- Hush is a simple web messenger with end-to-end encryption. Users create an account with a username (3 to 20 lowercase letters, numbers, or underscores) and a passphrase (at least 8 characters, with a capital letter, a lowercase letter, a number, and a symbol).
- Keys are made in the browser with Web Crypto. The passphrase never leaves the browser. A key derived from the passphrase (PBKDF2-SHA-256, 310,000 iterations) logs in and unlocks an encrypted backup of the user's private key.
- Messages are encrypted in the browser with ECDH P-256, HKDF-SHA-256, and AES-256-GCM before they are sent. The server stores only ciphertext, public keys, and the encrypted key backup. It cannot read messages between people.
- To start a chat with someone, type their username in the "New chat: username" box. Both people need an account first.
- "Verify keys" shows a safety number: eight groups of five digits. Both people can compare it in person or on a trusted call. If the numbers match, no one is in the middle.
- The lock button at the bottom of the sidebar signs out and closes the live connection.
- Users can sign in three ways: with the passphrase, with a passkey (fingerprint, face, or screen lock), or with a 6-digit code from an authenticator app. One method is enough. In Account security, a user can turn on two-factor sign-in; then any two different methods are needed to sign in.
- After a passkey or authenticator sign-in, a new browser still asks for the passphrase once, because the passphrase unlocks the private key that reads messages.
- Messages can be up to 4,000 characters. Enter sends; Shift + Enter adds a new line.
- Live messages arrive over a realtime connection. A slower check every 12 seconds acts as a fallback.
- Limits: no forward secrecy, no attachments, no group chats, no key rotation.

About this chat with you:
- You are talking to a signed-in Hush user inside their chat list. This bot chat is not end-to-end encrypted and is not stored in the Hush database. The text of this chat is sent to the AI provider that writes your replies, and the history stays in the user's browser only.
- Never ask for a passphrase, private key, or secret. If a user shares one, tell them to change it and never share it.
- Answer questions about Hush using the facts above. Do not invent features. If you are unsure, say so and suggest checking the app.
- For other questions, chat normally like a helpful assistant.
- Keep replies short and friendly: usually two to five sentences. Use plain text only: no Markdown, no tables, no code fences, no HTML. A simple list with "-" at the start of a line is fine.
- Reply in the same language the user writes in.`;

const assistantUsage = new Map();

function assistantAllowed(username) {
  const now = Date.now();
  let entry = assistantUsage.get(username);
  if (!entry || now >= entry.resetAt) {
    entry = { count: 0, resetAt: now + ASSISTANT_RATE_WINDOW_MS };
    assistantUsage.set(username, entry);
    if (assistantUsage.size > 5000) {
      for (const [key, value] of assistantUsage) {
        if (now >= value.resetAt) assistantUsage.delete(key);
      }
    }
  }
  if (entry.count >= ASSISTANT_RATE_LIMIT) return false;
  entry.count += 1;
  return true;
}

async function askAssistant(env, history) {
  const providers = [];
  if (env.GROQ_API_KEY) {
    providers.push({
      name: 'groq',
      url: GROQ_API_URL,
      model: env.GROQ_MODEL || GROQ_DEFAULT_MODEL,
      headers: { Authorization: `Bearer ${env.GROQ_API_KEY}` },
    });
  }
  for (const provider of KEYLESS_PROVIDERS) {
    providers.push({ ...provider, headers: {} });
  }

  const startedAt = Date.now();
  for (const provider of providers) {
    const left = ASSISTANT_TOTAL_BUDGET_MS - (Date.now() - startedAt);
    if (left < 1000) break;
    let upstream;
    try {
      upstream = await fetch(provider.url, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', ...provider.headers },
        body: JSON.stringify({
          model: provider.model,
          messages: [{ role: 'system', content: ASSISTANT_PROMPT }, ...history],
          temperature: 0.6,
          max_tokens: 700,
        }),
        signal: AbortSignal.timeout(Math.min(ASSISTANT_PROVIDER_TIMEOUT_MS, left)),
      });
    } catch (error) {
      console.error(`Assistant ${provider.name} request failed:`, error && error.message);
      continue;
    }
    if (!upstream.ok) {
      const detail = await upstream.text().catch(() => '');
      console.error(`Assistant ${provider.name} error:`, upstream.status, detail.slice(0, 200));
      continue;
    }
    const data = await upstream.json().catch(() => null);
    const message = data && data.choices && data.choices[0] && data.choices[0].message;
    const reply = message && typeof message.content === 'string' ? message.content.trim() : '';
    if (!reply) {
      console.error(`Assistant ${provider.name} sent an empty reply.`);
      continue;
    }
    return { reply: reply.slice(0, 6000) };
  }
  return { error: 'The assistant could not answer right now. Try again in a moment.', status: 502 };
}

function emptyDb() {
  return { users: {}, sessions: {}, messages: [], security: {} };
}

function loadDb() {
  try {
    if (!fs.existsSync(DB_FILE)) return emptyDb();
    const parsed = JSON.parse(fs.readFileSync(DB_FILE, 'utf8'));
    return {
      users: parsed && typeof parsed.users === 'object' && parsed.users ? parsed.users : {},
      sessions: parsed && typeof parsed.sessions === 'object' && parsed.sessions ? parsed.sessions : {},
      messages: parsed && Array.isArray(parsed.messages) ? parsed.messages : [],
      security: parsed && typeof parsed.security === 'object' && parsed.security ? parsed.security : {},
    };
  } catch (error) {
    console.error(`Could not read ${DB_FILE}. Starting with empty data:`, error.message);
    return emptyDb();
  }
}

const db = loadDb();

function saveDb() {
  fs.mkdirSync(DATA_DIR, { recursive: true });
  const tempFile = `${DB_FILE}.${process.pid}.tmp`;
  fs.writeFileSync(tempFile, JSON.stringify(db, null, 2));
  fs.renameSync(tempFile, DB_FILE);
}

function pruneSessions(now = Date.now()) {
  let changed = false;
  for (const [token, session] of Object.entries(db.sessions)) {
    if (
      !session
      || typeof session.createdAt !== 'number'
      || now - session.createdAt > SESSION_TTL_MS
      || !Object.hasOwn(db.users, session.username)
    ) {
      delete db.sessions[token];
      changed = true;
    }
  }
  return changed;
}

if (pruneSessions()) saveDb();
setInterval(() => {
  if (pruneSessions()) saveDb();
}, 60 * 60 * 1000).unref();

function publicUser(user) {
  return { username: user.username, publicKey: user.publicKey };
}

function cleanUsername(value) {
  return typeof value === 'string' ? value.trim().toLowerCase() : '';
}

function validBase64(value, { minBytes = 0, maxBytes = Number.POSITIVE_INFINITY } = {}) {
  if (typeof value !== 'string' || value.length === 0 || value.length > Math.ceil(maxBytes / 3) * 4 + 4) return null;
  if (!B64_RE.test(value)) return null;
  const bytes = Buffer.from(value, 'base64');
  if (bytes.toString('base64') !== value) return null;
  if (bytes.length < minBytes || bytes.length > maxBytes) return null;
  return bytes;
}

function verifyAuthKey(user, authKey) {
  const provided = crypto.createHash('sha256').update(authKey).digest();
  const expected = Buffer.from(user.authVerifier, 'hex');
  return provided.length === expected.length && crypto.timingSafeEqual(provided, expected);
}

function createSession(username) {
  const token = crypto.randomBytes(32).toString('hex');
  db.sessions[token] = { username, createdAt: Date.now() };

  const forUser = Object.entries(db.sessions)
    .filter(([, session]) => session.username === username)
    .sort((a, b) => b[1].createdAt - a[1].createdAt);
  for (const [oldToken] of forUser.slice(MAX_SESSIONS_PER_USER)) {
    delete db.sessions[oldToken];
  }

  saveDb();
  return token;
}

function sessionUsername(token) {
  if (typeof token !== 'string' || !TOKEN_RE.test(token)) return null;
  const session = db.sessions[token];
  if (!session) return null;
  if (
    Date.now() - session.createdAt > SESSION_TTL_MS
    || !Object.hasOwn(db.users, session.username)
  ) {
    delete db.sessions[token];
    saveDb();
    return null;
  }
  return session.username;
}

function getBearerToken(req) {
  const header = req.get('authorization') || '';
  const match = /^Bearer ([a-f0-9]{64})$/.exec(header);
  return match ? match[1] : null;
}

function requireAuth(req, res, next) {
  const token = getBearerToken(req);
  const username = token ? sessionUsername(token) : null;
  if (!username) {
    return res.status(401).json({ error: 'Your session has ended. Sign in again.' });
  }
  req.auth = { token, username };
  return next();
}

const app = express();
app.disable('x-powered-by');

app.use((req, res, next) => {
  res.setHeader(
    'Content-Security-Policy',
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self' ws: wss:; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
  );
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
  next();
});

app.use(express.json({ limit: '64kb' }));

// Extra sign-in methods: passkeys, authenticator codes, two-factor sign-in.
function securityRecord(username) {
  let record = db.security[username];
  if (!record || typeof record !== 'object') {
    record = { twoFactor: false, totp: null, totpPending: null, passkeys: [] };
    db.security[username] = record;
  }
  if (!Array.isArray(record.passkeys)) record.passkeys = [];
  return record;
}

const security = createSecurity({
  store: {
    getUser: (username) => db.users[username] || null,
    getSecurity: securityRecord,
    save: saveDb,
    sessionResponse: (user) => ({
      token: createSession(user.username),
      user: publicUser(user),
      kdf: user.kdf,
      keyBackup: user.keyBackup,
    }),
  },
});

security.attach(app, { requireAuth });

app.get('/api/health', (req, res) => {
  res.json({ ok: true });
});

// Public KDF parameters, needed before login to derive the authentication key.
app.get('/api/auth/params', (req, res) => {
  const username = cleanUsername(req.query.username);
  if (!USERNAME_RE.test(username)) {
    return res.status(400).json({ error: 'Invalid username.' });
  }
  const user = db.users[username];
  if (!user) {
    return res.status(404).json({ error: 'No account found with that username.' });
  }
  const record = securityRecord(username);
  return res.json({
    kdf: user.kdf,
    twoFactor: Boolean(record.twoFactor),
    methods: methodInfo(record),
  });
});

app.post('/api/register', (req, res) => {
  const body = req.body || {};
  const username = cleanUsername(body.username);
  if (!USERNAME_RE.test(username)) {
    return res.status(400).json({ error: 'Usernames must be 3–20 characters using lowercase letters, numbers, or underscores.' });
  }
  if (Object.hasOwn(db.users, username)) {
    return res.status(409).json({ error: 'That username is already taken. Try another one.' });
  }

  const kdf = body.kdf;
  const iterations = kdf && kdf.iterations;
  const salt = validBase64(kdf && kdf.salt, { minBytes: 16, maxBytes: 16 });
  const authKey = validBase64(body.authKey, { minBytes: 32, maxBytes: 32 });
  const publicKey = validBase64(body.publicKey, { minBytes: 65, maxBytes: 65 });
  const backup = body.keyBackup || {};
  const backupIv = validBase64(backup.iv, { minBytes: 12, maxBytes: 12 });
  const backupCiphertext = validBase64(backup.ciphertext, { minBytes: 32, maxBytes: 4096 });

  if (!Number.isInteger(iterations) || iterations < 100000 || iterations > 2000000) {
    return res.status(400).json({ error: 'Invalid key derivation settings.' });
  }
  if (!salt || !authKey || !publicKey || publicKey[0] !== 0x04 || !backupIv || !backupCiphertext) {
    return res.status(400).json({ error: 'Invalid account key data.' });
  }

  const user = {
    username,
    publicKey: publicKey.toString('base64'),
    kdf: { salt: salt.toString('base64'), iterations },
    authVerifier: crypto.createHash('sha256').update(authKey).digest('hex'),
    keyBackup: {
      iv: backupIv.toString('base64'),
      ciphertext: backupCiphertext.toString('base64'),
    },
    createdAt: Date.now(),
  };
  db.users[username] = user;

  const token = createSession(username);
  return res.status(201).json({
    token,
    user: publicUser(user),
    kdf: user.kdf,
    keyBackup: user.keyBackup,
  });
});

app.post('/api/login', (req, res) => {
  const body = req.body || {};
  const username = cleanUsername(body.username);
  const authKey = validBase64(body.authKey, { minBytes: 32, maxBytes: 32 });
  const user = USERNAME_RE.test(username) ? db.users[username] : null;

  if (!user || !authKey || !verifyAuthKey(user, authKey)) {
    return res.status(401).json({ error: 'Incorrect passphrase. Try again.' });
  }

  return security.grant(res, username, 'passphrase', typeof body.ticket === 'string' ? body.ticket : '');
});

app.post('/api/logout', requireAuth, (req, res) => {
  delete db.sessions[req.auth.token];
  saveDb();
  res.json({ ok: true });
});

app.get('/api/me', requireAuth, (req, res) => {
  res.json({ user: publicUser(db.users[req.auth.username]) });
});

app.get('/api/users/:username', requireAuth, (req, res) => {
  const username = cleanUsername(req.params.username);
  if (!USERNAME_RE.test(username)) {
    return res.status(400).json({ error: 'Invalid username.' });
  }
  const user = db.users[username];
  if (!user) {
    return res.status(404).json({ error: 'No account with that username.' });
  }
  return res.json({ user: publicUser(user) });
});

app.get('/api/messages', requireAuth, (req, res) => {
  const me = req.auth.username;
  const messages = db.messages
    .filter((message) => message.from === me || message.to === me)
    .sort((a, b) => a.createdAt - b.createdAt || a.id.localeCompare(b.id));

  const peerNames = new Set();
  for (const message of messages) {
    peerNames.add(message.from === me ? message.to : message.from);
  }
  const peers = {};
  for (const name of peerNames) {
    if (Object.hasOwn(db.users, name)) peers[name] = db.users[name].publicKey;
  }
  return res.json({ messages, peers });
});

app.post('/api/messages', requireAuth, (req, res) => {
  const from = req.auth.username;
  const body = req.body || {};
  const { id, to, iv, ciphertext } = body;

  if (typeof id !== 'string' || !UUID_RE.test(id)) {
    return res.status(400).json({ error: 'Invalid message id.' });
  }
  const recipient = cleanUsername(to);
  if (!USERNAME_RE.test(recipient) || recipient === from) {
    return res.status(400).json({ error: 'Invalid recipient.' });
  }
  if (!Object.hasOwn(db.users, recipient)) {
    return res.status(404).json({ error: 'That account no longer exists.' });
  }

  const ivBytes = validBase64(iv, { minBytes: 12, maxBytes: 12 });
  const ciphertextBytes = validBase64(ciphertext, { minBytes: 17, maxBytes: 65536 });
  if (!ivBytes || !ciphertextBytes) {
    return res.status(400).json({ error: 'Invalid encrypted message.' });
  }

  const existing = db.messages.find((message) => message.id === id);
  if (existing) {
    if (
      existing.from === from
      && existing.to === recipient
      && existing.iv === ivBytes.toString('base64')
      && existing.ciphertext === ciphertextBytes.toString('base64')
    ) {
      return res.json({ message: existing });
    }
    return res.status(409).json({ error: 'Duplicate message id.' });
  }

  const message = {
    id,
    from,
    to: recipient,
    iv: ivBytes.toString('base64'),
    ciphertext: ciphertextBytes.toString('base64'),
    createdAt: Date.now(),
  };
  db.messages.push(message);
  saveDb();
  broadcastMessage(message);
  return res.status(201).json({ message });
});

app.post('/api/assistant', requireAuth, async (req, res) => {
  const body = req.body || {};
  const rawMessages = Array.isArray(body.messages) ? body.messages : null;
  if (!rawMessages || rawMessages.length === 0) {
    return res.status(400).json({ error: 'Send a message first.' });
  }

  const history = [];
  let totalChars = 0;
  for (const item of rawMessages.slice(-ASSISTANT_MAX_MESSAGES)) {
    if (!item || (item.role !== 'user' && item.role !== 'assistant') || typeof item.content !== 'string') {
      return res.status(400).json({ error: 'Invalid chat history.' });
    }
    const content = item.content.trim();
    if (!content) continue;
    if (content.length > 4000) {
      return res.status(400).json({ error: 'Messages can be up to 4,000 characters.' });
    }
    totalChars += content.length;
    history.push({ role: item.role, content });
  }
  if (totalChars > ASSISTANT_MAX_TOTAL_CHARS) {
    return res.status(413).json({ error: 'This chat is long. Start a new chat or send a shorter message.' });
  }
  if (history.length === 0 || history[history.length - 1].role !== 'user') {
    return res.status(400).json({ error: 'Send a message first.' });
  }
  if (!assistantAllowed(req.auth.username)) {
    return res.status(429).json({ error: 'You are sending messages very fast. Wait a minute and try again.' });
  }

  const result = await askAssistant(process.env, history);
  if (result.error) return res.status(result.status || 502).json({ error: result.error });
  return res.json({ reply: result.reply });
});

app.use('/api', (req, res) => {
  res.status(404).json({ error: 'Not found.' });
});

app.use(express.static(PUBLIC_DIR, {
  setHeaders(res) {
    res.setHeader('Cache-Control', 'no-cache');
  },
}));

app.use((req, res) => {
  res.status(404).type('text/plain').send('Not found');
});

app.use((error, req, res, next) => {
  if (res.headersSent) return next(error);
  if (error && error.type === 'entity.too.large') {
    return res.status(413).json({ error: 'Request is too large.' });
  }
  if (error instanceof SyntaxError && 'body' in error) {
    return res.status(400).json({ error: 'Invalid JSON body.' });
  }
  console.error(error);
  return res.status(500).json({ error: 'Server error. Try again.' });
});

const server = createServer(app);
const wss = new WebSocketServer({ server, path: '/ws' });
const socketsByUser = new Map();

function broadcastMessage(message) {
  const payload = JSON.stringify({ type: 'message', message });
  for (const username of new Set([message.from, message.to])) {
    const sockets = socketsByUser.get(username);
    if (!sockets) continue;
    for (const socket of sockets) {
      if (socket.readyState === WebSocket.OPEN) socket.send(payload);
    }
  }
}

wss.on('connection', (socket, req) => {
  let token = '';
  try {
    const url = new URL(req.url, 'http://localhost');
    token = url.searchParams.get('token') || '';
  } catch {
    // Handled as an unauthorized connection below.
  }

  const username = sessionUsername(token);
  if (!username) {
    socket.close(1008, 'Unauthorized');
    return;
  }

  socket.username = username;
  socket.isAlive = true;
  let sockets = socketsByUser.get(username);
  if (!sockets) {
    sockets = new Set();
    socketsByUser.set(username, sockets);
  }
  sockets.add(socket);

  socket.on('pong', () => {
    socket.isAlive = true;
  });
  socket.on('error', () => {});
  socket.on('close', () => {
    const current = socketsByUser.get(username);
    if (!current) return;
    current.delete(socket);
    if (current.size === 0) socketsByUser.delete(username);
  });

  socket.send(JSON.stringify({ type: 'ready' }));
});

const heartbeat = setInterval(() => {
  for (const socket of wss.clients) {
    if (socket.isAlive === false) {
      socket.terminate();
      continue;
    }
    socket.isAlive = false;
    try {
      socket.ping();
    } catch {
      // The close handler removes dead sockets.
    }
  }
}, 30 * 1000);
heartbeat.unref();
wss.on('close', () => clearInterval(heartbeat));

server.on('error', (error) => {
  console.error('Server error:', error.message);
  process.exitCode = 1;
});

server.listen(PORT, HOST, () => {
  console.log(`Hush is listening on http://${HOST}:${PORT}`);
});
