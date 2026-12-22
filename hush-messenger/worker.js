// Hush on Cloudflare Workers (Freebuff Sites).
// Serves the static app from ./public and the API from D1 storage.
// Real-time delivery uses the Sites realtime rooms, one room per user.

import { createRealtimeTicket, publishRealtime } from './freebuff-realtime/server.js';

const SESSION_TTL_MS = 7 * 24 * 60 * 60 * 1000;
const MAX_SESSIONS_PER_USER = 25;
const USERNAME_RE = /^[a-z0-9_]{3,20}$/;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const B64_RE = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;
const TOKEN_RE = /^[a-f0-9]{64}$/;
const MAX_BODY_CHARS = 100 * 1024;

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
- Hush is a simple web messenger with end-to-end encryption. Users create an account with a username (3 to 20 lowercase letters, numbers, or underscores) and a passphrase (at least 8 characters).
- Keys are made in the browser with Web Crypto. The passphrase never leaves the browser. A key derived from the passphrase (PBKDF2-SHA-256, 310,000 iterations) logs in and unlocks an encrypted backup of the user's private key.
- Messages are encrypted in the browser with ECDH P-256, HKDF-SHA-256, and AES-256-GCM before they are sent. The server stores only ciphertext, public keys, and the encrypted key backup. It cannot read messages between people.
- To start a chat with someone, type their username in the "New chat: username" box. Both people need an account first.
- "Verify keys" shows a safety number: eight groups of five digits. Both people can compare it in person or on a trusted call. If the numbers match, no one is in the middle.
- The lock button at the bottom of the sidebar signs out and closes the live connection.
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

const encoder = new TextEncoder();

const CSP = [
  "default-src 'self'",
  "script-src 'self'",
  "style-src 'self'",
  "img-src 'self' data:",
  "font-src 'self'",
  "connect-src 'self' ws: wss:",
  "object-src 'none'",
  "base-uri 'none'",
  "form-action 'self'",
  "frame-ancestors 'none'",
].join('; ');

/* Small helpers */

function json(value, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(value), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
      ...extraHeaders,
    },
  });
}

function withSecurityHeaders(response) {
  const headers = new Headers(response.headers);
  headers.set('Content-Security-Policy', CSP);
  headers.set('X-Content-Type-Options', 'nosniff');
  headers.set('X-Frame-Options', 'DENY');
  headers.set('Referrer-Policy', 'no-referrer');
  headers.set('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
  return new Response(response.body, { status: response.status, statusText: response.statusText, headers });
}

function cleanUsername(value) {
  return typeof value === 'string' ? value.trim().toLowerCase() : '';
}

function bytesToBase64(bytes) {
  let binary = '';
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    binary += String.fromCharCode.apply(null, bytes.subarray(i, i + chunkSize));
  }
  return btoa(binary);
}

function decodeBase64(value, { minBytes = 0, maxBytes = Number.POSITIVE_INFINITY } = {}) {
  if (typeof value !== 'string' || value.length === 0 || value.length > Math.ceil(maxBytes / 3) * 4 + 4) return null;
  if (!B64_RE.test(value)) return null;
  let bytes;
  try {
    const binary = atob(value);
    bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i += 1) bytes[i] = binary.charCodeAt(i);
  } catch {
    return null;
  }
  if (bytesToBase64(bytes) !== value) return null;
  if (bytes.length < minBytes || bytes.length > maxBytes) return null;
  return bytes;
}

async function sha256Hex(value) {
  const data = typeof value === 'string' ? encoder.encode(value) : value;
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', data));
  let hex = '';
  for (const byte of digest) hex += byte.toString(16).padStart(2, '0');
  return hex;
}

function randomHex(byteLength) {
  const bytes = crypto.getRandomValues(new Uint8Array(byteLength));
  let hex = '';
  for (const byte of bytes) hex += byte.toString(16).padStart(2, '0');
  return hex;
}

function safeEqualHex(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

async function readJsonBody(request) {
  let text;
  try {
    text = await request.text();
  } catch {
    return { error: json({ error: 'Invalid request body.' }, 400) };
  }
  if (text.length > MAX_BODY_CHARS) return { error: json({ error: 'Request is too large.' }, 413) };
  if (!text) return { body: {} };
  try {
    const parsed = JSON.parse(text);
    return { body: parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed : {} };
  } catch {
    return { error: json({ error: 'Invalid JSON body.' }, 400) };
  }
}

/* Database */

let schemaPromise = null;

function ensureSchema(env) {
  if (!schemaPromise) {
    schemaPromise = env.DB.batch([
      env.DB.prepare(`CREATE TABLE IF NOT EXISTS users (
        username TEXT PRIMARY KEY,
        public_key TEXT NOT NULL,
        kdf_salt TEXT NOT NULL,
        kdf_iterations INTEGER NOT NULL,
        auth_verifier TEXT NOT NULL,
        backup_iv TEXT NOT NULL,
        backup_ciphertext TEXT NOT NULL,
        created_at INTEGER NOT NULL
      )`),
      env.DB.prepare(`CREATE TABLE IF NOT EXISTS sessions (
        token_hash TEXT PRIMARY KEY,
        username TEXT NOT NULL,
        created_at INTEGER NOT NULL
      )`),
      env.DB.prepare('CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions (username, created_at)'),
      env.DB.prepare(`CREATE TABLE IF NOT EXISTS messages (
        id TEXT PRIMARY KEY,
        from_user TEXT NOT NULL,
        to_user TEXT NOT NULL,
        iv TEXT NOT NULL,
        ciphertext TEXT NOT NULL,
        created_at INTEGER NOT NULL
      )`),
      env.DB.prepare('CREATE INDEX IF NOT EXISTS idx_messages_from ON messages (from_user)'),
      env.DB.prepare('CREATE INDEX IF NOT EXISTS idx_messages_to ON messages (to_user)'),
    ]).catch((error) => {
      schemaPromise = null;
      throw error;
    });
  }
  return schemaPromise;
}

function rowToUser(row) {
  if (!row) return null;
  return {
    username: row.username,
    publicKey: row.public_key,
    kdf: { salt: row.kdf_salt, iterations: row.kdf_iterations },
    authVerifier: row.auth_verifier,
    keyBackup: { iv: row.backup_iv, ciphertext: row.backup_ciphertext },
  };
}

function publicUser(user) {
  return { username: user.username, publicKey: user.publicKey };
}

function rowToMessage(row) {
  return {
    id: row.id,
    from: row.from_user,
    to: row.to_user,
    iv: row.iv,
    ciphertext: row.ciphertext,
    createdAt: row.created_at,
  };
}

async function findUser(env, username) {
  const row = await env.DB.prepare('SELECT * FROM users WHERE username = ?').bind(username).first();
  return rowToUser(row);
}

/* Sessions */

async function createSession(env, username) {
  const token = randomHex(32);
  const tokenHash = await sha256Hex(token);
  const now = Date.now();
  await env.DB.batch([
    env.DB.prepare('DELETE FROM sessions WHERE username = ? AND created_at <= ?').bind(username, now - SESSION_TTL_MS),
    env.DB.prepare('INSERT INTO sessions (token_hash, username, created_at) VALUES (?, ?, ?)').bind(tokenHash, username, now),
    env.DB.prepare(
      'DELETE FROM sessions WHERE username = ? AND token_hash NOT IN (SELECT token_hash FROM sessions WHERE username = ? ORDER BY created_at DESC LIMIT ?)',
    ).bind(username, username, MAX_SESSIONS_PER_USER),
  ]);
  return token;
}

async function sessionUsername(env, token) {
  if (typeof token !== 'string' || !TOKEN_RE.test(token)) return null;
  const tokenHash = await sha256Hex(token);
  const row = await env.DB.prepare(
    `SELECT s.username AS username, s.created_at AS created_at
       FROM sessions s JOIN users u ON u.username = s.username
      WHERE s.token_hash = ?`,
  ).bind(tokenHash).first();
  if (!row) return null;
  if (Date.now() - row.created_at > SESSION_TTL_MS) {
    await env.DB.prepare('DELETE FROM sessions WHERE token_hash = ?').bind(tokenHash).run();
    return null;
  }
  return row.username;
}

async function requireAuth(request, env) {
  const header = request.headers.get('authorization') || '';
  const match = /^Bearer ([a-f0-9]{64})$/.exec(header);
  const token = match ? match[1] : null;
  const username = token ? await sessionUsername(env, token) : null;
  if (!username) return { error: json({ error: 'Your session has ended. Sign in again.' }, 401) };
  return { token, username };
}

function requireSameOrigin(request, url) {
  const origin = request.headers.get('origin');
  if (origin && origin !== url.origin) return json({ error: 'Forbidden origin.' }, 403);
  return null;
}

/* API handlers */

async function handleRegister(request, env) {
  const parsed = await readJsonBody(request);
  if (parsed.error) return parsed.error;
  const body = parsed.body;

  const username = cleanUsername(body.username);
  if (!USERNAME_RE.test(username)) {
    return json({ error: 'Usernames must be 3–20 characters using lowercase letters, numbers, or underscores.' }, 400);
  }
  if (await findUser(env, username)) {
    return json({ error: 'That username is already taken. Try another one.' }, 409);
  }

  const kdf = body.kdf;
  const iterations = kdf && kdf.iterations;
  const salt = decodeBase64(kdf && kdf.salt, { minBytes: 16, maxBytes: 16 });
  const authKey = decodeBase64(body.authKey, { minBytes: 32, maxBytes: 32 });
  const publicKey = decodeBase64(body.publicKey, { minBytes: 65, maxBytes: 65 });
  const backup = body.keyBackup || {};
  const backupIv = decodeBase64(backup.iv, { minBytes: 12, maxBytes: 12 });
  const backupCiphertext = decodeBase64(backup.ciphertext, { minBytes: 32, maxBytes: 4096 });

  if (!Number.isInteger(iterations) || iterations < 100000 || iterations > 2000000) {
    return json({ error: 'Invalid key derivation settings.' }, 400);
  }
  if (!salt || !authKey || !publicKey || publicKey[0] !== 0x04 || !backupIv || !backupCiphertext) {
    return json({ error: 'Invalid account key data.' }, 400);
  }

  const now = Date.now();
  try {
    await env.DB.prepare(
      `INSERT INTO users (username, public_key, kdf_salt, kdf_iterations, auth_verifier, backup_iv, backup_ciphertext, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
    ).bind(
      username,
      bytesToBase64(publicKey),
      bytesToBase64(salt),
      iterations,
      await sha256Hex(authKey),
      bytesToBase64(backupIv),
      bytesToBase64(backupCiphertext),
      now,
    ).run();
  } catch (error) {
    if (String(error && error.message).includes('UNIQUE')) {
      return json({ error: 'That username is already taken. Try another one.' }, 409);
    }
    throw error;
  }

  const user = await findUser(env, username);
  if (!user) return json({ error: 'Server error. Try again.' }, 500);
  const token = await createSession(env, username);
  return json({ token, user: publicUser(user), kdf: user.kdf, keyBackup: user.keyBackup }, 201);
}

async function handleLogin(request, env) {
  const parsed = await readJsonBody(request);
  if (parsed.error) return parsed.error;
  const body = parsed.body;

  const username = cleanUsername(body.username);
  const authKey = decodeBase64(body.authKey, { minBytes: 32, maxBytes: 32 });
  const user = USERNAME_RE.test(username) ? await findUser(env, username) : null;

  if (!user || !authKey) {
    return json({ error: 'Incorrect passphrase. Try again.' }, 401);
  }
  const provided = await sha256Hex(authKey);
  if (!safeEqualHex(provided, user.authVerifier)) {
    return json({ error: 'Incorrect passphrase. Try again.' }, 401);
  }

  const token = await createSession(env, username);
  return json({ token, user: publicUser(user), kdf: user.kdf, keyBackup: user.keyBackup });
}

async function handleListMessages(env, me) {
  const result = await env.DB.prepare(
    `SELECT id, from_user, to_user, iv, ciphertext, created_at
       FROM messages
      WHERE from_user = ? OR to_user = ?
      ORDER BY created_at ASC, id ASC`,
  ).bind(me, me).all();
  const messages = (result.results || []).map(rowToMessage);

  const peerNames = new Set();
  for (const message of messages) peerNames.add(message.from === me ? message.to : message.from);
  const peers = {};
  const names = [...peerNames];
  for (let i = 0; i < names.length; i += 50) {
    const chunk = names.slice(i, i + 50);
    const placeholders = chunk.map(() => '?').join(', ');
    const rows = await env.DB.prepare(`SELECT username, public_key FROM users WHERE username IN (${placeholders})`)
      .bind(...chunk)
      .all();
    for (const row of rows.results || []) peers[row.username] = row.public_key;
  }
  return { messages, peers };
}

async function handleSendMessage(request, env, from) {
  const parsed = await readJsonBody(request);
  if (parsed.error) return parsed.error;
  const body = parsed.body;
  const { id, to, iv, ciphertext } = body;

  if (typeof id !== 'string' || !UUID_RE.test(id)) {
    return json({ error: 'Invalid message id.' }, 400);
  }
  const recipient = cleanUsername(to);
  if (!USERNAME_RE.test(recipient) || recipient === from) {
    return json({ error: 'Invalid recipient.' }, 400);
  }
  if (!(await env.DB.prepare('SELECT 1 AS ok FROM users WHERE username = ?').bind(recipient).first())) {
    return json({ error: 'That account no longer exists.' }, 404);
  }

  const ivBytes = decodeBase64(iv, { minBytes: 12, maxBytes: 12 });
  const ciphertextBytes = decodeBase64(ciphertext, { minBytes: 17, maxBytes: 65536 });
  if (!ivBytes || !ciphertextBytes) {
    return json({ error: 'Invalid encrypted message.' }, 400);
  }
  const ivB64 = bytesToBase64(ivBytes);
  const ciphertextB64 = bytesToBase64(ciphertextBytes);

  const existingRow = await env.DB.prepare('SELECT * FROM messages WHERE id = ?').bind(id).first();
  if (existingRow) {
    const existing = rowToMessage(existingRow);
    if (existing.from === from && existing.to === recipient && existing.iv === ivB64 && existing.ciphertext === ciphertextB64) {
      return json({ message: existing });
    }
    return json({ error: 'Duplicate message id.' }, 409);
  }

  const message = { id, from, to: recipient, iv: ivB64, ciphertext: ciphertextB64, createdAt: Date.now() };
  try {
    await env.DB.prepare(
      'INSERT INTO messages (id, from_user, to_user, iv, ciphertext, created_at) VALUES (?, ?, ?, ?, ?, ?)',
    ).bind(message.id, message.from, message.to, message.iv, message.ciphertext, message.createdAt).run();
  } catch (error) {
    const raced = await env.DB.prepare('SELECT * FROM messages WHERE id = ?').bind(id).first();
    if (raced) {
      const existing = rowToMessage(raced);
      if (existing.from === from && existing.to === recipient && existing.iv === ivB64 && existing.ciphertext === ciphertextB64) {
        return json({ message: existing });
      }
      return json({ error: 'Duplicate message id.' }, 409);
    }
    throw error;
  }

  // Push to both users' rooms after the message is saved. Realtime is
  // best-effort: clients also poll and refresh a snapshot on connect.
  const event = { message };
  const deliveries = [
    `user:${message.from}`,
    `user:${message.to}`,
  ].map((room) => publishRealtime(env, { room, event: 'message', data: event }).catch(() => {}));
  await Promise.all(deliveries);

  return json({ message }, 201);
}

async function handleRealtimeTicket(request, env, url, auth, requestUrl) {
  const room = `user:${auth.username}`;
  try {
    const ticket = await createRealtimeTicket(env, {
      room,
      userId: auth.username,
      origin: requestUrl.origin,
      publish: false,
      presence: false,
    });
    return json(ticket, 200, { 'Cache-Control': 'private, no-store' });
  } catch (error) {
    console.error('Realtime ticket failed:', error && error.message);
    return json({ error: 'Realtime is not available right now.' }, 503);
  }
}

async function handleAssistant(request, env, username) {
  const parsed = await readJsonBody(request);
  if (parsed.error) return parsed.error;
  const body = parsed.body;
  const rawMessages = Array.isArray(body.messages) ? body.messages : null;
  if (!rawMessages || rawMessages.length === 0) {
    return json({ error: 'Send a message first.' }, 400);
  }

  const history = [];
  let totalChars = 0;
  for (const item of rawMessages.slice(-ASSISTANT_MAX_MESSAGES)) {
    if (!item || (item.role !== 'user' && item.role !== 'assistant') || typeof item.content !== 'string') {
      return json({ error: 'Invalid chat history.' }, 400);
    }
    const content = item.content.trim();
    if (!content) continue;
    if (content.length > 4000) {
      return json({ error: 'Messages can be up to 4,000 characters.' }, 400);
    }
    totalChars += content.length;
    history.push({ role: item.role, content });
  }
  if (totalChars > ASSISTANT_MAX_TOTAL_CHARS) {
    return json({ error: 'This chat is long. Start a new chat or send a shorter message.' }, 413);
  }
  if (history.length === 0 || history[history.length - 1].role !== 'user') {
    return json({ error: 'Send a message first.' }, 400);
  }
  if (!assistantAllowed(username)) {
    return json({ error: 'You are sending messages very fast. Wait a minute and try again.' }, 429);
  }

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
    return json({ reply: reply.slice(0, 6000) });
  }
  return json({ error: 'The assistant could not answer right now. Try again in a moment.' }, 502);
}

async function handleApi(request, env, url) {
  const path = url.pathname;
  const method = request.method;

  if (path === '/api/health' && method === 'GET') return json({ ok: true });

  if (path === '/api/auth/params' && method === 'GET') {
    const username = cleanUsername(url.searchParams.get('username'));
    if (!USERNAME_RE.test(username)) return json({ error: 'Invalid username.' }, 400);
    const user = await findUser(env, username);
    if (!user) return json({ error: 'No account found with that username.' }, 404);
    return json({ kdf: user.kdf });
  }

  if (method === 'POST') {
    const originError = requireSameOrigin(request, url);
    if (originError) return originError;
  }

  if (path === '/api/register' && method === 'POST') return handleRegister(request, env);
  if (path === '/api/login' && method === 'POST') return handleLogin(request, env);

  const auth = await requireAuth(request, env);
  if (auth.error) return auth.error;

  if (path === '/api/logout' && method === 'POST') {
    await env.DB.prepare('DELETE FROM sessions WHERE token_hash = ?').bind(await sha256Hex(auth.token)).run();
    return json({ ok: true });
  }

  if (path === '/api/me' && method === 'GET') {
    const user = await findUser(env, auth.username);
    if (!user) return json({ error: 'Your session has ended. Sign in again.' }, 401);
    return json({ user: publicUser(user) });
  }

  if (path.startsWith('/api/users/') && method === 'GET') {
    const username = cleanUsername(decodeURIComponent(path.slice('/api/users/'.length)));
    if (!USERNAME_RE.test(username)) return json({ error: 'Invalid username.' }, 400);
    const user = await findUser(env, username);
    if (!user) return json({ error: 'No account with that username.' }, 404);
    return json({ user: publicUser(user) });
  }

  if (path === '/api/messages' && method === 'GET') {
    return json(await handleListMessages(env, auth.username));
  }

  if (path === '/api/messages' && method === 'POST') {
    return handleSendMessage(request, env, auth.username);
  }

  if (path === '/api/realtime/ticket' && method === 'POST') {
    return handleRealtimeTicket(request, env, url, auth, url);
  }

  if (path === '/api/assistant' && method === 'POST') {
    return handleAssistant(request, env, auth.username);
  }

  return json({ error: 'Not found.' }, 404);
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (url.pathname.startsWith('/api/')) {
      try {
        await ensureSchema(env);
        const response = await handleApi(request, env, url);
        return withSecurityHeaders(response);
      } catch (error) {
        console.error('API error:', error && (error.stack || error.message || error));
        return withSecurityHeaders(json({ error: 'Server error. Try again.' }, 500));
      }
    }

    const response = await env.ASSETS.fetch(request);
    return withSecurityHeaders(response);
  },
};
