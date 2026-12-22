import express from 'express';
import { createServer } from 'node:http';
import { WebSocketServer, WebSocket } from 'ws';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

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

function emptyDb() {
  return { users: {}, sessions: {}, messages: [] };
}

function loadDb() {
  try {
    if (!fs.existsSync(DB_FILE)) return emptyDb();
    const parsed = JSON.parse(fs.readFileSync(DB_FILE, 'utf8'));
    return {
      users: parsed && typeof parsed.users === 'object' && parsed.users ? parsed.users : {},
      sessions: parsed && typeof parsed.sessions === 'object' && parsed.sessions ? parsed.sessions : {},
      messages: parsed && Array.isArray(parsed.messages) ? parsed.messages : [],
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
  return res.json({ kdf: user.kdf });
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

  const token = createSession(username);
  return res.json({
    token,
    user: publicUser(user),
    kdf: user.kdf,
    keyBackup: user.keyBackup,
  });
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
