// Browser-side cryptography for Hush.
// The passphrase and private key never leave this module's caller except as
// the derived authentication key (which cannot decrypt the key backup).

const subtle = globalThis.crypto.subtle;
const encoder = new TextEncoder();
const decoder = new TextDecoder();

export const KDF_ITERATIONS = 310000;
export const MAX_MESSAGE_LENGTH = 4000;

const USERNAME_RE = /^[a-z0-9_]{3,20}$/;

export function normalizeUsername(value) {
  return String(value ?? '').trim().toLowerCase();
}

export function isValidUsername(value) {
  return USERNAME_RE.test(value);
}

export function bytesToBase64(bytes) {
  const view = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let binary = '';
  const chunkSize = 0x8000;
  for (let i = 0; i < view.length; i += chunkSize) {
    binary += String.fromCharCode.apply(null, view.subarray(i, i + chunkSize));
  }
  return btoa(binary);
}

export function base64ToBytes(value) {
  const binary = atob(value);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

function backupAad(username) {
  return encoder.encode(`hush-backup-v1:${username}`);
}

function messageAad(id, from, to) {
  return encoder.encode(`hush-msg-v1|${id}|${from}|${to}`);
}

async function deriveAccountMaterial(passphrase, salt, iterations) {
  // 512 bits from PBKDF2: the first half authenticates the account, the second
  // half wraps the private key. The server learns only the first half.
  const material = await subtle.importKey(
    'raw',
    encoder.encode(String(passphrase).normalize('NFKC')),
    'PBKDF2',
    false,
    ['deriveBits'],
  );
  const bits = new Uint8Array(await subtle.deriveBits(
    { name: 'PBKDF2', salt, iterations, hash: 'SHA-256' },
    material,
    512,
  ));
  const authKey = bits.slice(0, 32);
  const wrapKeyBytes = bits.slice(32);
  const wrapKey = await subtle.importKey('raw', wrapKeyBytes, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
  return { authKeyB64: bytesToBase64(authKey), wrapKey };
}

/**
 * Create a fresh identity for registration.
 * Returns the public account payload (safe to send to the server) plus the
 * live private key for this browser session.
 */
export async function prepareNewIdentity(passphrase, username) {
  const salt = globalThis.crypto.getRandomValues(new Uint8Array(16));
  const kdf = { salt: bytesToBase64(salt), iterations: KDF_ITERATIONS };
  const { authKeyB64, wrapKey } = await deriveAccountMaterial(passphrase, salt, KDF_ITERATIONS);

  const keyPair = await subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
  const publicKeyRaw = new Uint8Array(await subtle.exportKey('raw', keyPair.publicKey));
  const privateKeyPkcs8 = await subtle.exportKey('pkcs8', keyPair.privateKey);
  const publicKeyB64 = bytesToBase64(publicKeyRaw);

  const iv = globalThis.crypto.getRandomValues(new Uint8Array(12));
  const ciphertext = await subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: backupAad(username), tagLength: 128 },
    wrapKey,
    privateKeyPkcs8,
  );

  // Use non-extractable runtime handles after the backup has been made.
  const privateKey = await subtle.importKey('pkcs8', privateKeyPkcs8, { name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits']);
  const publicKey = await subtle.importKey('raw', publicKeyRaw, { name: 'ECDH', namedCurve: 'P-256' }, false, []);

  return {
    authKeyB64,
    kdf,
    keyBackup: {
      iv: bytesToBase64(iv),
      ciphertext: bytesToBase64(new Uint8Array(ciphertext)),
    },
    publicKeyB64,
    publicKey,
    privateKey,
  };
}

/**
 * Derive the login material from the passphrase and the account's KDF params.
 */
export async function deriveLoginKeys(passphrase, kdf) {
  return deriveAccountMaterial(passphrase, base64ToBytes(kdf.salt), kdf.iterations);
}

/**
 * Decrypt and import the private key backup after a successful login.
 */
export async function decryptIdentity(wrapKey, username, keyBackup) {
  const pkcs8 = await subtle.decrypt(
    {
      name: 'AES-GCM',
      iv: base64ToBytes(keyBackup.iv),
      additionalData: backupAad(username),
      tagLength: 128,
    },
    wrapKey,
    base64ToBytes(keyBackup.ciphertext),
  );
  return subtle.importKey('pkcs8', pkcs8, { name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits']);
}

export function importPublicKey(publicKeyB64) {
  return subtle.importKey('raw', base64ToBytes(publicKeyB64), { name: 'ECDH', namedCurve: 'P-256' }, false, []);
}

// Derived message keys are cached per private-key handle and username pair.
// Identity keys never rotate in this app, so a pair always maps to one key.
const messageKeyCache = new WeakMap();

function getMessageKey(privateKey, peerPublicKey, usernameA, usernameB) {
  const pair = [usernameA, usernameB].sort().join('|');
  let forPrivateKey = messageKeyCache.get(privateKey);
  if (!forPrivateKey) {
    forPrivateKey = new Map();
    messageKeyCache.set(privateKey, forPrivateKey);
  }
  let pending = forPrivateKey.get(pair);
  if (!pending) {
    pending = (async () => {
      const sharedSecret = await subtle.deriveBits({ name: 'ECDH', public: peerPublicKey }, privateKey, 256);
      const hkdfKey = await subtle.importKey('raw', sharedSecret, 'HKDF', false, ['deriveKey']);
      return subtle.deriveKey(
        {
          name: 'HKDF',
          hash: 'SHA-256',
          salt: encoder.encode(`hush-pair-v1:${pair}`),
          info: encoder.encode('hush-message-key-v1'),
        },
        hkdfKey,
        { name: 'AES-GCM', length: 256 },
        false,
        ['encrypt', 'decrypt'],
      );
    })();
    forPrivateKey.set(pair, pending);
    pending.catch(() => forPrivateKey.delete(pair));
  }
  return pending;
}

/**
 * Encrypt one chat message. The message id, sender and recipient are bound to
 * the ciphertext as authenticated data, so the server cannot move a message
 * to another chat or change who sent it.
 */
export async function encryptMessage({ id, text, from, to, myPrivateKey, theirPublicKey }) {
  if (typeof text !== 'string' || text.length === 0) throw new Error('Message is empty.');
  if (text.length > MAX_MESSAGE_LENGTH) throw new Error('Message is too long.');

  const key = await getMessageKey(myPrivateKey, theirPublicKey, from, to);
  const iv = globalThis.crypto.getRandomValues(new Uint8Array(12));
  const payload = encoder.encode(JSON.stringify({ v: 1, text }));
  const ciphertext = await subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: messageAad(id, from, to), tagLength: 128 },
    key,
    payload,
  );

  return {
    id,
    to,
    iv: bytesToBase64(iv),
    ciphertext: bytesToBase64(new Uint8Array(ciphertext)),
  };
}

/**
 * Decrypt one chat message from the server. Throws if the ciphertext, sender,
 * recipient or message id has been altered.
 */
export async function decryptMessage({ message, myPrivateKey, theirPublicKey }) {
  const { id, from, to, iv, ciphertext } = message;
  const key = await getMessageKey(myPrivateKey, theirPublicKey, from, to);
  const plaintext = await subtle.decrypt(
    {
      name: 'AES-GCM',
      iv: base64ToBytes(iv),
      additionalData: messageAad(id, from, to),
      tagLength: 128,
    },
    key,
    base64ToBytes(ciphertext),
  );
  const data = JSON.parse(decoder.decode(plaintext));
  if (!data || data.v !== 1 || typeof data.text !== 'string') {
    throw new Error('Malformed message payload.');
  }
  return data.text;
}

/**
 * A short, symmetric fingerprint of both identities. Users can compare it out
 * of band to detect a substituted public key.
 */
export async function computeSafetyNumber(usernameA, publicKeyA, usernameB, publicKeyB) {
  const aFirst = usernameA < usernameB;
  const first = aFirst ? `${usernameA}:${publicKeyA}` : `${usernameB}:${publicKeyB}`;
  const second = aFirst ? `${usernameB}:${publicKeyB}` : `${usernameA}:${publicKeyA}`;
  const digest = new Uint8Array(await subtle.digest('SHA-256', encoder.encode(`hush-verify-v1|${first}|${second}`)));

  // 8 groups of 5 digits, built from 8 chunks of 4 bytes (32 bytes total).
  const groups = [];
  for (let i = 0; i < 8; i += 1) {
    let value = 0n;
    for (let j = 0; j < 4; j += 1) {
      value = (value << 8n) | BigInt(digest[i * 4 + j]);
    }
    groups.push((value % 100000n).toString().padStart(5, '0'));
  }
  return groups;
}
