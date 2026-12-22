// Browser helpers for sign-in security: passphrase rules, passkeys (WebAuthn),
// and the Account security panel (passkeys, authenticator app, two-factor).

/* Passphrase rules */

export function passphraseRules(passphrase) {
  const value = String(passphrase || '');
  return [
    { id: 'length', label: '8 or more characters', ok: value.length >= 8 },
    { id: 'lower', label: 'one lowercase letter (a–z)', ok: /[a-z]/.test(value) },
    { id: 'upper', label: 'one uppercase letter (A–Z)', ok: /[A-Z]/.test(value) },
    { id: 'number', label: 'one number (0–9)', ok: /[0-9]/.test(value) },
    { id: 'symbol', label: 'one symbol (!@#$…)', ok: /[^A-Za-z0-9\s]/.test(value) },
  ];
}

export function passphraseProblems(passphrase) {
  return passphraseRules(passphrase).filter((rule) => !rule.ok).map((rule) => rule.label);
}

/* Base64url and passkeys */

export function bytesToBase64Url(bytes) {
  let binary = '';
  for (let i = 0; i < bytes.length; i += 1) binary += String.fromCharCode(bytes[i]);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function base64UrlToBytes(value) {
  const padded = value.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (value.length % 4)) % 4);
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

export function passkeysSupported() {
  return typeof window !== 'undefined'
    && typeof window.PublicKeyCredential !== 'undefined'
    && Boolean(navigator.credentials && navigator.credentials.create && navigator.credentials.get);
}

export async function createPasskeyCredential(options) {
  if (!passkeysSupported()) throw Object.assign(new Error('This browser does not support passkeys.'), { name: 'NotSupportedError' });
  const publicKey = {
    challenge: base64UrlToBytes(options.challenge),
    rp: options.rp,
    user: {
      id: base64UrlToBytes(options.user.id),
      name: options.user.name,
      displayName: options.user.displayName,
    },
    pubKeyCredParams: options.pubKeyCredParams,
    authenticatorSelection: options.authenticatorSelection,
    excludeCredentials: (options.excludeCredentials || []).map((item) => ({
      type: item.type,
      id: base64UrlToBytes(item.id),
    })),
    timeout: options.timeout,
    attestation: options.attestation || 'none',
  };
  const credential = await navigator.credentials.create({ publicKey });
  if (!credential) throw Object.assign(new Error('Passkey setup was cancelled.'), { name: 'NotAllowedError' });
  const response = credential.response;
  const rawId = new Uint8Array(credential.rawId);
  return {
    id: bytesToBase64Url(rawId),
    rawId: bytesToBase64Url(rawId),
    type: credential.type,
    response: {
      clientDataJSON: bytesToBase64Url(new Uint8Array(response.clientDataJSON)),
      attestationObject: bytesToBase64Url(new Uint8Array(response.attestationObject)),
      transports: typeof response.getTransports === 'function' ? response.getTransports() : [],
    },
  };
}

export async function getPasskeyCredential(options) {
  if (!passkeysSupported()) throw Object.assign(new Error('This browser does not support passkeys.'), { name: 'NotSupportedError' });
  const publicKey = {
    challenge: base64UrlToBytes(options.challenge),
    rpId: options.rpId,
    allowCredentials: (options.allowCredentials || []).map((item) => ({
      type: item.type || 'public-key',
      id: base64UrlToBytes(item.id),
    })),
    userVerification: 'preferred',
    timeout: 60000,
  };
  const credential = await navigator.credentials.get({ publicKey });
  if (!credential) throw Object.assign(new Error('Passkey sign-in was cancelled.'), { name: 'NotAllowedError' });
  const response = credential.response;
  const rawId = new Uint8Array(credential.rawId);
  return {
    id: bytesToBase64Url(rawId),
    rawId: bytesToBase64Url(rawId),
    type: credential.type,
    response: {
      clientDataJSON: bytesToBase64Url(new Uint8Array(response.clientDataJSON)),
      authenticatorData: bytesToBase64Url(new Uint8Array(response.authenticatorData)),
      signature: bytesToBase64Url(new Uint8Array(response.signature)),
      userHandle: response.userHandle ? bytesToBase64Url(new Uint8Array(response.userHandle)) : null,
    },
  };
}

export function passkeyErrorMessage(error) {
  if (!error) return 'Passkey request failed. Try again.';
  if (error.name === 'NotSupportedError') return 'This browser or device does not support passkeys. Use a passphrase or authenticator code.';
  if (error.name === 'InvalidStateError') return 'This passkey is already set up on this device.';
  if (error.name === 'NotAllowedError' || error.name === 'AbortError') return 'The passkey request was cancelled or timed out.';
  if (error.name === 'SecurityError') return 'Passkeys need a secure (https) page and the same site address.';
  return error.message || 'Passkey request failed. Try again.';
}

/* Account security dialog */

export function initSecurityPanel({ api, showToast }) {
  const $ = (id) => document.getElementById(id);
  const dialog = $('securityDialog');
  const els = {
    passkeyList: $('passkeyList'),
    passkeyLabel: $('passkeyLabel'),
    addPasskeyBtn: $('addPasskeyBtn'),
    passkeyMsg: $('passkeyMsg'),
    totpState: $('totpState'),
    totpSetup: $('totpSetup'),
    totpSecret: $('totpSecret'),
    totpLink: $('totpLink'),
    totpSetupCode: $('totpSetupCode'),
    totpEnableBtn: $('totpEnableBtn'),
    totpOffRow: $('totpOffRow'),
    totpSetupBtn: $('totpSetupBtn'),
    totpDisableRow: $('totpDisableRow'),
    totpDisableCode: $('totpDisableCode'),
    totpDisableBtn: $('totpDisableBtn'),
    totpMsg: $('totpMsg'),
    twoFactorToggle: $('twoFactorToggle'),
    twoFactorNote: $('twoFactorNote'),
    twoFactorMsg: $('twoFactorMsg'),
  };
  let current = null;
  let busy = false;

  function message(el, text) {
    el.textContent = text || '';
    el.hidden = !text;
  }

  function clearMessages() {
    message(els.passkeyMsg, '');
    message(els.totpMsg, '');
    message(els.twoFactorMsg, '');
  }

  function render(security) {
    current = security;
    // Passkeys
    els.passkeyList.replaceChildren();
    if (!security.passkeys.length) {
      const li = document.createElement('li');
      li.className = 'passkey-none';
      li.textContent = 'No passkey yet.';
      els.passkeyList.append(li);
    }
    for (const passkey of security.passkeys) {
      const li = document.createElement('li');
      li.className = 'passkey-item';
      const name = document.createElement('span');
      name.className = 'passkey-name';
      name.textContent = passkey.label || 'Passkey';
      const actions = document.createElement('span');
      actions.className = 'passkey-actions';
      const remove = document.createElement('button');
      remove.type = 'button';
      remove.className = 'link-btn';
      remove.textContent = 'Remove';
      remove.addEventListener('click', () => removePasskey(passkey.id));
      actions.append(remove);
      li.append(name, actions);
      els.passkeyList.append(li);
    }
    els.addPasskeyBtn.disabled = !passkeysSupported() || security.passkeys.length >= 10;

    // Authenticator app
    els.totpState.textContent = security.totp ? 'On. A 6-digit code from your authenticator app works as a sign-in method.' : 'Off';
    els.totpSetup.hidden = true;
    els.totpOffRow.hidden = security.totp;
    els.totpDisableRow.hidden = !security.totp;
    els.totpSetupCode.value = '';
    els.totpDisableCode.value = '';

    // Two-factor
    els.twoFactorToggle.checked = Boolean(security.twoFactor);
    els.twoFactorToggle.disabled = !security.twoFactor && security.methodCount < 2;
    els.twoFactorNote.textContent = security.methodCount < 2
      ? 'Add a passkey or an authenticator app first. Then any two of the three methods will be needed to sign in.'
      : 'When on, sign-in needs any two of the three methods. When off, any one method is enough.';
  }

  async function refresh() {
    const data = await api('/api/security');
    render(data.security);
  }

  async function removePasskey(id) {
    if (busy) return;
    busy = true;
    clearMessages();
    try {
      const data = await api('/api/passkey/remove', { method: 'POST', body: { id } });
      render(data.security);
      showToast('Passkey removed.');
    } catch (error) {
      message(els.passkeyMsg, error.message || 'Could not remove the passkey.');
    } finally {
      busy = false;
    }
  }

  async function addPasskey() {
    if (busy) return;
    if (!passkeysSupported()) {
      message(els.passkeyMsg, passkeyErrorMessage({ name: 'NotSupportedError' }));
      return;
    }
    busy = true;
    clearMessages();
    els.addPasskeyBtn.disabled = true;
    const label = els.passkeyLabel.value.trim();
    try {
      const options = await api('/api/passkey/register/begin', { method: 'POST', body: { label } });
      let credential;
      try {
        credential = await createPasskeyCredential(options);
      } catch (error) {
        message(els.passkeyMsg, passkeyErrorMessage(error));
        return;
      }
      const data = await api('/api/passkey/register/finish', { method: 'POST', body: { ticket: options.ticket, credential, label } });
      els.passkeyLabel.value = '';
      render(data.security);
      showToast('Passkey added.');
    } catch (error) {
      message(els.passkeyMsg, error.message || 'Could not add the passkey.');
    } finally {
      busy = false;
      if (current) els.addPasskeyBtn.disabled = !passkeysSupported() || current.passkeys.length >= 10;
    }
  }

  async function startTotpSetup() {
    if (busy) return;
    busy = true;
    clearMessages();
    try {
      const data = await api('/api/security/totp/setup', { method: 'POST' });
      els.totpSecret.textContent = data.secret.match(/.{1,4}/g).join(' ');
      els.totpLink.href = data.otpauthUrl;
      els.totpSetup.hidden = false;
      els.totpSetupCode.value = '';
      els.totpSetupCode.focus();
    } catch (error) {
      message(els.totpMsg, error.message || 'Could not start authenticator setup.');
    } finally {
      busy = false;
    }
  }

  async function enableTotp() {
    if (busy) return;
    busy = true;
    clearMessages();
    els.totpEnableBtn.disabled = true;
    try {
      const data = await api('/api/security/totp/enable', { method: 'POST', body: { code: els.totpSetupCode.value } });
      render(data.security);
      showToast('Authenticator app turned on.');
    } catch (error) {
      message(els.totpMsg, error.message || 'Could not turn on the authenticator app.');
    } finally {
      busy = false;
      els.totpEnableBtn.disabled = false;
    }
  }

  async function disableTotp() {
    if (busy) return;
    busy = true;
    clearMessages();
    els.totpDisableBtn.disabled = true;
    try {
      const data = await api('/api/security/totp/disable', { method: 'POST', body: { code: els.totpDisableCode.value } });
      render(data.security);
      showToast('Authenticator app turned off.');
    } catch (error) {
      message(els.totpMsg, error.message || 'Could not turn off the authenticator app.');
    } finally {
      busy = false;
      els.totpDisableBtn.disabled = false;
    }
  }

  async function toggleTwoFactor() {
    if (busy) return;
    busy = true;
    clearMessages();
    const wanted = els.twoFactorToggle.checked;
    els.twoFactorToggle.disabled = true;
    try {
      const data = await api('/api/security/twofactor', { method: 'POST', body: { enabled: wanted } });
      render(data.security);
      showToast(wanted ? 'Two-factor sign-in is on.' : 'Two-factor sign-in is off.');
    } catch (error) {
      message(els.twoFactorMsg, error.message || 'Could not change two-factor sign-in.');
      if (current) els.twoFactorToggle.checked = Boolean(current.twoFactor);
      els.twoFactorToggle.disabled = false;
    } finally {
      busy = false;
    }
  }

  els.addPasskeyBtn.addEventListener('click', addPasskey);
  els.totpSetupBtn.addEventListener('click', startTotpSetup);
  els.totpEnableBtn.addEventListener('click', enableTotp);
  els.totpDisableBtn.addEventListener('click', disableTotp);
  els.twoFactorToggle.addEventListener('change', toggleTwoFactor);
  dialog.addEventListener('click', (event) => {
    if (event.target === dialog) dialog.close();
  });

  return {
    async open() {
      clearMessages();
      if (!dialog.open) dialog.showModal();
      try {
        await refresh();
      } catch (error) {
        message(els.passkeyMsg, error.message || 'Could not load account security.');
      }
    },
  };
}
