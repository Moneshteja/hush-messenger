// Express routes for extra sign-in methods: passkeys (WebAuthn),
// authenticator app codes (TOTP), and optional two-factor sign-in.
// Sign-in rule: any one method works. If two-factor is on, any two
// different methods are needed.

import crypto from 'node:crypto';
import {
  bytesToBase64Url,
  generateTotpSecret,
  totpUri,
  verifyTotp,
  verifyPasskeyRegistration,
  verifyPasskeyAssertion,
} from './security.js';

const TICKET_TTL_MS = 5 * 60 * 1000;
const MAX_PASSKEYS = 10;

const signInTickets = new Map();
const signUpChallenges = new Map();

function prune(now = Date.now()) {
  for (const [key, value] of signInTickets) if (now >= value.expiresAt) signInTickets.delete(key);
  for (const [key, value] of signUpChallenges) if (now >= value.expiresAt) signUpChallenges.delete(key);
}

export function methodInfo(security) {
  return {
    passphrase: true,
    passkey: Array.isArray(security.passkeys) && security.passkeys.length > 0,
    totp: Boolean(security.totp && security.totp.secret),
  };
}

function methodCount(security) {
  return Object.values(methodInfo(security)).filter(Boolean).length;
}

function remainingMethods(security, used) {
  return Object.entries(methodInfo(security))
    .filter(([name, ready]) => ready && !used.includes(name))
    .map(([name]) => name);
}

function securitySummary(security) {
  const methods = methodInfo(security);
  return {
    twoFactor: Boolean(security.twoFactor),
    totp: methods.totp,
    passkeys: security.passkeys.map((item) => ({ id: item.id, label: item.label, createdAt: item.createdAt })),
    methods,
    methodCount: Object.values(methods).filter(Boolean).length,
  };
}

function siteOrigin(req) {
  // Browsers send the Origin header on these POST requests. Use it first, so
  // reverse proxies that rewrite the Host header do not change the passkey site.
  const originHeader = req.get('origin') || '';
  if (/^https?:\/\//.test(originHeader)) {
    try {
      const parsed = new URL(originHeader);
      return { origin: parsed.origin, rpId: parsed.hostname };
    } catch {
      // Fall through to the request host below.
    }
  }
  const host = (req.get('x-forwarded-host') || req.get('host') || 'localhost').split(',')[0].trim();
  const forwarded = (req.get('x-forwarded-proto') || '').split(',')[0].trim();
  const proto = forwarded || req.protocol || 'http';
  return { origin: `${proto}://${host}`, rpId: host.replace(/:\d+$/, '') };
}

function cleanBody(req) {
  const body = req.body;
  return body && typeof body === 'object' && !Array.isArray(body) ? body : {};
}

function passkeySignInOptions(ticket, security) {
  return {
    ticket: ticket.token,
    challenge: ticket.challenge,
    rpId: ticket.rpId,
    allowCredentials: security.passkeys.map((item) => ({ type: 'public-key', id: item.id })),
  };
}

export function createSecurity({ store }) {
  // Step logic shared by all methods. Returns the next step for this sign-in.
  function finishFactor(username, method, ticketToken) {
    prune();
    const user = store.getUser(username);
    if (!user) return { ok: false, status: 401, error: 'Sign-in failed. Try again.' };
    const security = store.getSecurity(username);

    let ticket = null;
    if (ticketToken) {
      ticket = signInTickets.get(ticketToken);
      if (!ticket || ticket.username !== username) {
        return { ok: false, status: 400, error: 'This sign-in step expired. Start again.' };
      }
      if (ticket.methods.includes(method)) {
        return { ok: false, status: 400, error: 'Use a different method for the second step.' };
      }
    }

    const used = ticket ? [...ticket.methods, method] : [method];
    const needsSecond = Boolean(security.twoFactor) && used.length < 2;
    if (!needsSecond) {
      if (ticket) signInTickets.delete(ticket.token);
      return { ok: true, twoFactor: false, username };
    }
    if (ticket) {
      ticket.methods = used;
      ticket.challenge = null;
      ticket.expiresAt = Date.now() + TICKET_TTL_MS;
    } else {
      ticket = {
        token: crypto.randomBytes(24).toString('hex'),
        username,
        methods: used,
        challenge: null,
        rpId: null,
        expiresAt: Date.now() + TICKET_TTL_MS,
      };
      signInTickets.set(ticket.token, ticket);
    }
    return {
      ok: true,
      twoFactor: true,
      username,
      ticket: ticket.token,
      methods: remainingMethods(security, used),
    };
  }

  // Send the result of finishFactor. Full sign-in returns the session data.
  function grant(res, username, method, ticketToken) {
    const result = finishFactor(username, method, ticketToken);
    if (!result.ok) return res.status(result.status || 400).json({ error: result.error });
    const user = store.getUser(username);
    if (!result.twoFactor) return res.json(store.sessionResponse(user));
    return res.json({
      twoFactor: true,
      ticket: result.ticket,
      methods: result.methods,
      kdf: user.kdf,
      user: { username: user.username, publicKey: user.publicKey },
    });
  }

  function attach(app, { requireAuth }) {
    app.get('/api/security', requireAuth, (req, res) => {
      res.json({ security: securitySummary(store.getSecurity(req.auth.username)) });
    });

    app.post('/api/totp/login', async (req, res) => {
      const body = cleanBody(req);
      const username = typeof body.username === 'string' ? body.username.trim().toLowerCase() : '';
      const user = store.getUser(username);
      const security = user ? store.getSecurity(username) : null;
      if (!user || !security || !security.totp) {
        return res.status(401).json({ error: 'That code is not correct.' });
      }
      const ok = await verifyTotp(security.totp.secret, body.code);
      if (!ok) {
        return res.status(401).json({ error: 'That code is not correct. Check the time on your device and try again.' });
      }
      return grant(res, username, 'totp', typeof body.ticket === 'string' ? body.ticket : '');
    });

    app.post('/api/passkey/begin', (req, res) => {
      prune();
      const body = cleanBody(req);
      const username = typeof body.username === 'string' ? body.username.trim().toLowerCase() : '';
      const { rpId } = siteOrigin(req);
      const ticketToken = typeof body.ticket === 'string' ? body.ticket : '';

      if (ticketToken) {
        const ticket = signInTickets.get(ticketToken);
        if (!ticket || ticket.username !== username) {
          return res.status(400).json({ error: 'This sign-in step expired. Start again.' });
        }
        const security = store.getSecurity(username);
        if (!security.passkeys.length) return res.status(400).json({ error: 'No passkey is set up for this account.' });
        ticket.challenge = bytesToBase64Url(crypto.randomBytes(32));
        ticket.rpId = rpId;
        ticket.expiresAt = Date.now() + TICKET_TTL_MS;
        return res.json(passkeySignInOptions(ticket, security));
      }

      const user = username ? store.getUser(username) : null;
      const security = user ? store.getSecurity(username) : null;
      if (!user || !security || !security.passkeys.length) {
        return res.status(404).json({ error: 'No passkey is set up for this username.' });
      }
      const ticket = {
        token: crypto.randomBytes(24).toString('hex'),
        username,
        methods: [],
        challenge: bytesToBase64Url(crypto.randomBytes(32)),
        rpId,
        expiresAt: Date.now() + TICKET_TTL_MS,
      };
      signInTickets.set(ticket.token, ticket);
      return res.json(passkeySignInOptions(ticket, security));
    });

    app.post('/api/passkey/finish', async (req, res) => {
      prune();
      const body = cleanBody(req);
      const ticket = typeof body.ticket === 'string' ? signInTickets.get(body.ticket) : null;
      if (!ticket || !ticket.challenge) {
        return res.status(400).json({ error: 'This sign-in step expired. Start again.' });
      }
      const username = ticket.username;
      const security = store.getSecurity(username);
      const credentialId = body.credential && typeof body.credential.id === 'string' ? body.credential.id : '';
      const passkey = security.passkeys.find((item) => item.id === credentialId);
      if (!passkey) return res.status(400).json({ error: 'This passkey is not set up for this account.' });
      const { origin, rpId } = siteOrigin(req);
      try {
        const checked = await verifyPasskeyAssertion({
          credential: body.credential,
          challenge: ticket.challenge,
          origin,
          rpId,
          publicKey: passkey.publicKey,
          counter: passkey.counter || 0,
        });
        passkey.counter = checked.counter;
        passkey.lastUsedAt = Date.now();
        store.save();
      } catch (error) {
        return res.status(400).json({ error: (error && error.message) || 'Passkey sign-in failed.' });
      }
      return grant(res, username, 'passkey', ticket.token);
    });

    app.post('/api/passkey/register/begin', requireAuth, (req, res) => {
      prune();
      const { username } = req.auth;
      const security = store.getSecurity(username);
      if (security.passkeys.length >= MAX_PASSKEYS) {
        return res.status(400).json({ error: 'You can add up to 10 passkeys.' });
      }
      const { rpId } = siteOrigin(req);
      const challenge = bytesToBase64Url(crypto.randomBytes(32));
      const token = crypto.randomBytes(24).toString('hex');
      signUpChallenges.set(token, { username, challenge, expiresAt: Date.now() + TICKET_TTL_MS });
      return res.json({
        ticket: token,
        challenge,
        rpId,
        rp: { name: 'Hush', id: rpId },
        user: { id: bytesToBase64Url(Buffer.from(username, 'utf8')), name: username, displayName: username },
        pubKeyCredParams: [{ type: 'public-key', alg: -7 }, { type: 'public-key', alg: -257 }],
        authenticatorSelection: { residentKey: 'preferred', userVerification: 'preferred' },
        excludeCredentials: security.passkeys.map((item) => ({ type: 'public-key', id: item.id })),
        timeout: 60000,
        attestation: 'none',
      });
    });

    app.post('/api/passkey/register/finish', requireAuth, async (req, res) => {
      prune();
      const { username } = req.auth;
      const body = cleanBody(req);
      const pending = typeof body.ticket === 'string' ? signUpChallenges.get(body.ticket) : null;
      if (!pending || pending.username !== username) {
        return res.status(400).json({ error: 'Passkey setup expired. Try again.' });
      }
      signUpChallenges.delete(body.ticket);
      const { origin, rpId } = siteOrigin(req);
      let verified;
      try {
        verified = await verifyPasskeyRegistration({
          credential: body.credential,
          challenge: pending.challenge,
          origin,
          rpId,
        });
      } catch (error) {
        return res.status(400).json({ error: (error && error.message) || 'Passkey setup failed.' });
      }
      const security = store.getSecurity(username);
      if (security.passkeys.some((item) => item.id === verified.id)) {
        return res.status(409).json({ error: 'This passkey is already added.' });
      }
      if (security.passkeys.length >= MAX_PASSKEYS) {
        return res.status(400).json({ error: 'You can add up to 10 passkeys.' });
      }
      const label = typeof body.label === 'string' ? body.label.trim().slice(0, 40) : '';
      security.passkeys.push({
        id: verified.id,
        publicKey: verified.publicKey,
        counter: verified.counter,
        label: label || 'Passkey',
        createdAt: Date.now(),
      });
      store.save();
      return res.json({ security: securitySummary(security) });
    });

    app.post('/api/passkey/remove', requireAuth, (req, res) => {
      const security = store.getSecurity(req.auth.username);
      const id = typeof cleanBody(req).id === 'string' ? cleanBody(req).id : '';
      const before = security.passkeys.length;
      security.passkeys = security.passkeys.filter((item) => item.id !== id);
      if (security.passkeys.length === before) return res.status(404).json({ error: 'Passkey not found.' });
      if (security.twoFactor && methodCount(security) < 2) security.twoFactor = false;
      store.save();
      return res.json({ security: securitySummary(security) });
    });

    app.post('/api/security/totp/setup', requireAuth, (req, res) => {
      const { username } = req.auth;
      const security = store.getSecurity(username);
      if (security.totp) return res.status(400).json({ error: 'An authenticator app is already set up.' });
      const secret = generateTotpSecret();
      security.totpPending = secret;
      store.save();
      return res.json({ secret, otpauthUrl: totpUri(username, secret), account: username });
    });

    app.post('/api/security/totp/enable', requireAuth, async (req, res) => {
      const { username } = req.auth;
      const security = store.getSecurity(username);
      if (!security.totpPending) return res.status(400).json({ error: 'Start authenticator setup first.' });
      const ok = await verifyTotp(security.totpPending, cleanBody(req).code);
      if (!ok) {
        return res.status(400).json({ error: 'That code is not correct. Check the time on your device and try again.' });
      }
      security.totp = { secret: security.totpPending, enabledAt: Date.now() };
      security.totpPending = null;
      store.save();
      return res.json({ security: securitySummary(security) });
    });

    app.post('/api/security/totp/disable', requireAuth, async (req, res) => {
      const { username } = req.auth;
      const security = store.getSecurity(username);
      if (!security.totp) return res.status(400).json({ error: 'No authenticator app is set up.' });
      const ok = await verifyTotp(security.totp.secret, cleanBody(req).code);
      if (!ok) {
        return res.status(400).json({ error: 'Enter a current code from your authenticator app to turn it off.' });
      }
      security.totp = null;
      security.totpPending = null;
      if (security.twoFactor && methodCount(security) < 2) security.twoFactor = false;
      store.save();
      return res.json({ security: securitySummary(security) });
    });

    app.post('/api/security/twofactor', requireAuth, (req, res) => {
      const { username } = req.auth;
      const security = store.getSecurity(username);
      const enabled = Boolean(cleanBody(req).enabled);
      if (enabled && methodCount(security) < 2) {
        return res.status(400).json({ error: 'Add a passkey or an authenticator app first. Then any two methods can be used to sign in.' });
      }
      security.twoFactor = enabled;
      store.save();
      return res.json({ security: securitySummary(security) });
    });
  }

  return { attach, grant };
}
