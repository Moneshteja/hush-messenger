// Shared helpers for Hush sign-in security: TOTP (authenticator app codes)
// and passkeys (WebAuthn). Works in Node 22 and Cloudflare Workers.

const encoder = new TextEncoder();
const decoder = new TextDecoder();
const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

/* Base64url and Base32 */

export function bytesToBase64Url(bytes) {
  let binary = '';
  for (let i = 0; i < bytes.length; i += 1) binary += String.fromCharCode(bytes[i]);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function base64UrlToBytes(value) {
  if (typeof value !== 'string' || value.length === 0) throw new Error('Invalid passkey data.');
  const padded = value.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (value.length % 4)) % 4);
  let binary;
  try {
    binary = atob(padded);
  } catch {
    throw new Error('Invalid passkey data.');
  }
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

export function base32Encode(bytes) {
  let bits = 0;
  let value = 0;
  let out = '';
  for (const byte of bytes) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      out += B32[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += B32[(value << (5 - bits)) & 31];
  return out;
}

export function base32Decode(text) {
  const clean = String(text || '').toUpperCase().replace(/[^A-Z2-7]/g, '');
  let bits = 0;
  let value = 0;
  const out = [];
  for (const ch of clean) {
    value = (value << 5) | B32.indexOf(ch);
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 255);
      bits -= 8;
    }
  }
  return new Uint8Array(out);
}

/* Authenticator app codes (TOTP, RFC 6238: 6 digits, 30 seconds, SHA-1) */

export function generateTotpSecret() {
  return base32Encode(crypto.getRandomValues(new Uint8Array(20)));
}

export async function totpCode(secret, counter) {
  const key = await crypto.subtle.importKey(
    'raw',
    base32Decode(secret),
    { name: 'HMAC', hash: 'SHA-1' },
    false,
    ['sign'],
  );
  const message = new Uint8Array(8);
  let big = BigInt(counter);
  for (let i = 7; i >= 0; i -= 1) {
    message[i] = Number(big & 255n);
    big >>= 8n;
  }
  const mac = new Uint8Array(await crypto.subtle.sign('HMAC', key, message));
  const offset = mac[mac.length - 1] & 0x0f;
  const binary = ((mac[offset] & 0x7f) << 24) | (mac[offset + 1] << 16) | (mac[offset + 2] << 8) | mac[offset + 3];
  return String(binary % 1000000).padStart(6, '0');
}

export async function verifyTotp(secret, code, { window = 1, now = Date.now() } = {}) {
  const clean = String(code == null ? '' : code).replace(/\s+/g, '');
  if (!/^\d{6}$/.test(clean) || !secret) return false;
  const counter = Math.floor(now / 30000);
  let matched = false;
  for (let offset = -window; offset <= window; offset += 1) {
    const expected = await totpCode(secret, counter + offset);
    let diff = 0;
    for (let i = 0; i < 6; i += 1) diff |= expected.charCodeAt(i) ^ clean.charCodeAt(i);
    if (diff === 0) matched = true;
  }
  return matched;
}

export function totpUri(username, secret, issuer = 'Hush') {
  const label = encodeURIComponent(`${issuer}:${username}`);
  return `otpauth://totp/${label}?secret=${secret}&issuer=${encodeURIComponent(issuer)}&algorithm=SHA1&digits=6&period=30`;
}

/* Minimal CBOR reader, enough for WebAuthn attestation and COSE keys */

function cborRead(bytes, offset = 0, depth = 0) {
  if (depth > 16) throw new Error('Passkey data is not valid.');
  if (offset >= bytes.length) throw new Error('Passkey data is not valid.');
  const initial = bytes[offset];
  const major = initial >> 5;
  const additional = initial & 31;
  let pos = offset + 1;
  let length = additional;
  if (additional === 24) {
    length = bytes[pos];
    pos += 1;
  } else if (additional === 25) {
    length = (bytes[pos] << 8) | bytes[pos + 1];
    pos += 2;
  } else if (additional === 26) {
    length = ((bytes[pos] << 24) | (bytes[pos + 1] << 16) | (bytes[pos + 2] << 8) | bytes[pos + 3]) >>> 0;
    pos += 4;
  } else if (additional >= 27) {
    throw new Error('Passkey data is not valid.');
  }
  switch (major) {
    case 0:
      return { value: length, next: pos };
    case 1:
      return { value: -1 - length, next: pos };
    case 2:
      if (pos + length > bytes.length) throw new Error('Passkey data is not valid.');
      return { value: bytes.subarray(pos, pos + length), next: pos + length };
    case 3:
      if (pos + length > bytes.length) throw new Error('Passkey data is not valid.');
      return { value: decoder.decode(bytes.subarray(pos, pos + length)), next: pos + length };
    case 4: {
      const items = [];
      for (let i = 0; i < length; i += 1) {
        const item = cborRead(bytes, pos, depth + 1);
        items.push(item.value);
        pos = item.next;
      }
      return { value: items, next: pos };
    }
    case 5: {
      const map = new Map();
      for (let i = 0; i < length; i += 1) {
        const key = cborRead(bytes, pos, depth + 1);
        const item = cborRead(bytes, key.next, depth + 1);
        map.set(key.value, item.value);
        pos = item.next;
      }
      return { value: map, next: pos };
    }
    case 6: {
      const item = cborRead(bytes, pos, depth + 1);
      return { value: item.value, next: item.next };
    }
    default:
      return { value: null, next: pos };
  }
}

/* Passkeys (WebAuthn) */

function coseToJwk(coseBytes) {
  const { value: map } = cborRead(coseBytes, 0);
  if (!(map instanceof Map)) throw new Error('Passkey public key is not valid.');
  const kty = map.get(1);
  if (kty === 2) {
    const crv = map.get(-1);
    const x = map.get(-2);
    const y = map.get(-3);
    if (crv !== 1 || !(x instanceof Uint8Array) || !(y instanceof Uint8Array)) {
      throw new Error('Only P-256 passkeys are supported.');
    }
    return {
      jwk: { kty: 'EC', crv: 'P-256', x: bytesToBase64Url(x), y: bytesToBase64Url(y), ext: true },
      alg: -7,
    };
  }
  if (kty === 3) {
    const n = map.get(-1);
    const e = map.get(-2);
    if (!(n instanceof Uint8Array) || !(e instanceof Uint8Array)) throw new Error('Passkey public key is not valid.');
    return {
      jwk: { kty: 'RSA', n: bytesToBase64Url(n), e: bytesToBase64Url(e), ext: true },
      alg: -257,
    };
  }
  throw new Error('This passkey type is not supported.');
}

async function importVerifyKey(publicKeyB64Url) {
  const { jwk, alg } = coseToJwk(base64UrlToBytes(publicKeyB64Url));
  if (alg === -7) {
    return crypto.subtle.importKey('jwk', jwk, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
  }
  return crypto.subtle.importKey('jwk', jwk, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify']);
}

function readUint32(bytes, offset) {
  return ((bytes[offset] << 24) | (bytes[offset + 1] << 16) | (bytes[offset + 2] << 8) | bytes[offset + 3]) >>> 0;
}

async function checkRpIdHash(authData, rpId) {
  if (!(authData instanceof Uint8Array) || authData.length < 37) throw new Error('Passkey data is not valid.');
  const hash = new Uint8Array(await crypto.subtle.digest('SHA-256', encoder.encode(rpId)));
  let diff = 0;
  for (let i = 0; i < 32; i += 1) diff |= hash[i] ^ authData[i];
  if (diff !== 0) throw new Error('This passkey was made for a different site.');
}

function parseClientData(credential, expectedType, challenge, origin) {
  if (!credential || credential.type !== 'public-key' || !credential.response) {
    throw new Error('Passkey data is missing.');
  }
  let clientData;
  try {
    clientData = JSON.parse(decoder.decode(base64UrlToBytes(credential.response.clientDataJSON)));
  } catch {
    throw new Error('Passkey data is not valid.');
  }
  if (clientData.type !== expectedType) throw new Error('Unexpected passkey response.');
  if (clientData.challenge !== challenge) throw new Error('Passkey challenge does not match. Try again.');
  if (clientData.origin !== origin) throw new Error('Passkey was made for a different site.');
  return clientData;
}

// Convert a DER-encoded ECDSA signature (WebAuthn) to raw r||s (Web Crypto).
function derToRaw(signature) {
  if (signature.length < 8 || signature[0] !== 0x30) throw new Error('Passkey signature is not valid.');
  let pos = 2;
  if (signature[1] & 0x80) pos = 2 + (signature[1] & 0x7f);
  const readInt = () => {
    if (signature[pos] !== 0x02) throw new Error('Passkey signature is not valid.');
    const len = signature[pos + 1];
    let start = pos + 2;
    const end = start + len;
    if (end > signature.length) throw new Error('Passkey signature is not valid.');
    while (end - start > 1 && signature[start] === 0) start += 1;
    const size = end - start;
    if (size > 32) throw new Error('Passkey signature is not valid.');
    const out = new Uint8Array(32);
    out.set(signature.subarray(start, end), 32 - size);
    pos = pos + 2 + len;
    return out;
  };
  const r = readInt();
  const s = readInt();
  const raw = new Uint8Array(64);
  raw.set(r, 0);
  raw.set(s, 32);
  return raw;
}

export async function verifyPasskeyRegistration({ credential, challenge, origin, rpId }) {
  parseClientData(credential, 'webauthn.create', challenge, origin);
  let attestation;
  try {
    attestation = cborRead(base64UrlToBytes(credential.response.attestationObject), 0).value;
  } catch {
    throw new Error('Passkey data is not valid.');
  }
  const authData = attestation instanceof Map ? attestation.get('authData') : null;
  if (!(authData instanceof Uint8Array) || authData.length < 55) throw new Error('Passkey data is not valid.');
  await checkRpIdHash(authData, rpId);
  const flags = authData[32];
  if ((flags & 0x01) === 0) throw new Error('Passkey user was not verified.');
  if ((flags & 0x40) === 0) throw new Error('Passkey data has no credential.');
  const counter = readUint32(authData, 33);
  const credIdLen = (authData[53] << 8) | authData[54];
  if (credIdLen < 16 || 55 + credIdLen >= authData.length) throw new Error('Passkey data is not valid.');
  const credId = authData.subarray(55, 55 + credIdLen);
  const coseStart = 55 + credIdLen;
  const cose = cborRead(authData, coseStart);
  const publicKeyBytes = authData.subarray(coseStart, cose.next);
  // Check that the key can be read and is a supported type.
  coseToJwk(publicKeyBytes);
  return {
    id: bytesToBase64Url(credId),
    publicKey: bytesToBase64Url(publicKeyBytes),
    counter,
  };
}

export async function verifyPasskeyAssertion({ credential, challenge, origin, rpId, publicKey, counter = 0 }) {
  parseClientData(credential, 'webauthn.get', challenge, origin);
  const response = credential.response;
  const authData = base64UrlToBytes(response.authenticatorData);
  await checkRpIdHash(authData, rpId);
  if ((authData[32] & 0x01) === 0) throw new Error('Passkey user was not verified.');
  const newCounter = readUint32(authData, 33);
  if (counter > 0 && newCounter > 0 && newCounter <= counter) {
    throw new Error('This passkey looks cloned. Sign in another way and remove it.');
  }
  const key = await importVerifyKey(publicKey);
  const clientHash = new Uint8Array(
    await crypto.subtle.digest('SHA-256', base64UrlToBytes(response.clientDataJSON)),
  );
  const signed = new Uint8Array(authData.length + clientHash.length);
  signed.set(authData, 0);
  signed.set(clientHash, authData.length);
  const signature = base64UrlToBytes(response.signature);
  let ok;
  if (key.algorithm && key.algorithm.name === 'ECDSA') {
    ok = await crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, key, derToRaw(signature), signed);
  } else {
    ok = await crypto.subtle.verify('RSASSA-PKCS1-v1_5', key, signature, signed);
  }
  if (!ok) throw new Error('Passkey signature is not valid.');
  return { counter: newCounter };
}
