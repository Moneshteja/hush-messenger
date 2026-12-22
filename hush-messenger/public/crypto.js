// Browser-side cryptography for Hush.
// The passphrase and private key never leave this module's caller except as
// the derived authentication key (which cannot decrypt the key backup).

const subtle = globalThis.crypto.subtle;
const encoder = new TextEncoder();
const decoder = new TextDecoder();

export const KDF_ITERATIONS = 310000;
export const MAX_MESSAGE_LENGTH = 4000;
export const MAX_ATTACHMENT_BYTES = 25 * 1024 * 1024;
export const MAX_ATTACHMENTS_PER_MESSAGE = 10;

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

// New messages bind the ciphertext to the two public keys instead of the two
// usernames. The keys do not change when a username changes, so old messages
// stay readable after a rename.
function messageAadV2(id, fromPublicKey, toPublicKey) {
  return encoder.encode(`hush-msg-v2|${id}|${fromPublicKey}|${toPublicKey}`);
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

// mode 'v2' derives the key from the two public keys, so a username change
// does not change the key. mode 'v1' is the old username-based derivation,
// kept so older messages still open.
function getMessageKey(privateKey, peerPublicKey, mode, a, b) {
  const sorted = [a, b].sort().join('|');
  const pair = `${mode}|${sorted}`;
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
      const salt = mode === 'v2' ? `hush-pair-v2:${sorted}` : `hush-pair-v1:${sorted}`;
      return subtle.deriveKey(
        {
          name: 'HKDF',
          hash: 'SHA-256',
          salt: encoder.encode(salt),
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
export async function encryptMessage({ id, text, attachments = [], from, to, myPrivateKey, theirPublicKey, myPublicKeyB64, theirPublicKeyB64 }) {
  const body = typeof text === 'string' ? text : '';
  const list = Array.isArray(attachments) ? attachments : [];
  if (body.length === 0 && list.length === 0) throw new Error('Message is empty.');
  if (body.length > MAX_MESSAGE_LENGTH) throw new Error('Message is too long.');
  if (list.length > MAX_ATTACHMENTS_PER_MESSAGE) throw new Error('Too many files in one message.');
  const files = list.map((item) => ({
    id: String(item.id),
    key: String(item.key),
    iv: String(item.iv),
    name: String(item.name || 'file').slice(0, 255),
    type: String(item.type || 'application/octet-stream').slice(0, 100),
    size: Number(item.size) || 0,
  }));

  const useKeys = Boolean(myPublicKeyB64 && theirPublicKeyB64);
  const key = useKeys
    ? await getMessageKey(myPrivateKey, theirPublicKey, 'v2', myPublicKeyB64, theirPublicKeyB64)
    : await getMessageKey(myPrivateKey, theirPublicKey, 'v1', from, to);
  const iv = globalThis.crypto.getRandomValues(new Uint8Array(12));
  const payload = encoder.encode(JSON.stringify({ v: 1, text: body, attachments: files }));
  const aad = useKeys
    ? messageAadV2(id, myPublicKeyB64, theirPublicKeyB64)
    : messageAad(id, from, to);
  const ciphertext = await subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: aad, tagLength: 128 },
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
export async function decryptMessage({
  message,
  myPrivateKey,
  theirPublicKey,
  myUsername = '',
  myPublicKeyB64 = '',
  theirPublicKeyB64 = '',
  aliases = {},
}) {
  const { id, from, to, iv, ciphertext } = message;
  const ciphertextBytes = base64ToBytes(ciphertext);
  const ivBytes = base64ToBytes(iv);

  let plaintext = null;
  // Current format: key and associated data come from the public keys, so a
  // username change does not affect the message.
  if (myPublicKeyB64 && theirPublicKeyB64) {
    const iAmSender = Boolean(myUsername) && from === myUsername;
    const fromKey = iAmSender ? myPublicKeyB64 : theirPublicKeyB64;
    const toKey = iAmSender ? theirPublicKeyB64 : myPublicKeyB64;
    const key = await getMessageKey(myPrivateKey, theirPublicKey, 'v2', myPublicKeyB64, theirPublicKeyB64);
    try {
      plaintext = await subtle.decrypt(
        { name: 'AES-GCM', iv: ivBytes, additionalData: messageAadV2(id, fromKey, toKey), tagLength: 128 },
        key,
        ciphertextBytes,
      );
    } catch {
      plaintext = null;
    }
  }
  // Older messages used the usernames for both the key and the associated
  // data. Try the current names and any old names that the server reports.
  if (!plaintext) {
    const fromNames = [from, ...((aliases && aliases[from]) || [])];
    const toNames = [to, ...((aliases && aliases[to]) || [])];
    for (const fromName of fromNames) {
      for (const toName of toNames) {
        const legacyKey = await getMessageKey(myPrivateKey, theirPublicKey, 'v1', fromName, toName);
        try {
          plaintext = await subtle.decrypt(
            { name: 'AES-GCM', iv: ivBytes, additionalData: messageAad(id, fromName, toName), tagLength: 128 },
            legacyKey,
            ciphertextBytes,
          );
          break;
        } catch {
          plaintext = null;
        }
      }
      if (plaintext) break;
    }
  }
  if (!plaintext) throw new Error('This message could not be decrypted.');
  const data = JSON.parse(decoder.decode(plaintext));
  if (!data || data.v !== 1) {
    throw new Error('Malformed message payload.');
  }
  const text = typeof data.text === 'string' ? data.text : '';
  const files = Array.isArray(data.attachments) ? data.attachments.filter((item) => item
    && typeof item.id === 'string' && typeof item.key === 'string' && typeof item.iv === 'string') : [];
  if (text.length === 0 && files.length === 0) throw new Error('Malformed message payload.');
  return { text, attachments: files };
}

/**
 * Encrypt one file with a fresh AES-256-GCM key. The key and IV travel inside
 * the end-to-end encrypted message, never to the server on their own.
 */
export async function encryptFile(bytes) {
  const key = await subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt']);
  const rawKey = new Uint8Array(await subtle.exportKey('raw', key));
  const iv = globalThis.crypto.getRandomValues(new Uint8Array(12));
  const ciphertext = await subtle.encrypt({ name: 'AES-GCM', iv, tagLength: 128 }, key, bytes);
  return {
    ciphertext: new Uint8Array(ciphertext),
    keyB64: bytesToBase64(rawKey),
    ivB64: bytesToBase64(iv),
  };
}

/**
 * Decrypt one file from its ciphertext bytes and the key from the message.
 */
export async function decryptFile({ ciphertext, keyB64, ivB64 }) {
  const key = await subtle.importKey('raw', base64ToBytes(keyB64), { name: 'AES-GCM' }, false, ['decrypt']);
  const plaintext = await subtle.decrypt(
    { name: 'AES-GCM', iv: base64ToBytes(ivB64), tagLength: 128 },
    key,
    ciphertext,
  );
  return new Uint8Array(plaintext);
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
