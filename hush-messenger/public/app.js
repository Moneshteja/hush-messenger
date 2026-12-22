import {
  normalizeUsername,
  isValidUsername,
  prepareNewIdentity,
  deriveLoginKeys,
  decryptIdentity,
  importPublicKey,
  encryptMessage,
  decryptMessage,
  computeSafetyNumber,
  MAX_MESSAGE_LENGTH,
} from './crypto.js';
import { connectRealtime } from './realtime.js';
import {
  passphraseRules,
  passphraseProblems,
  getPasskeyCredential,
  passkeyErrorMessage,
  initSecurityPanel,
} from './auth-methods.js';

const $ = (id) => document.getElementById(id);

// Built-in assistant contact. Usernames cannot contain a hyphen, so this
// name can never collide with a real account.
const BOT_USERNAME = 'hush-bot';
const BOT_TITLE = 'Hush Assistant';
const BOT_CONTEXT_MESSAGES = 16;
const BOT_STORED_MESSAGES = 60;

const ui = {
  authView: $('authView'),
  appView: $('appView'),
  tabSignIn: $('tabSignIn'),
  tabRegister: $('tabRegister'),
  authTitle: $('authTitle'),
  authSubtitle: $('authSubtitle'),
  authForm: $('authForm'),
  authUsername: $('authUsername'),
  authPassword: $('authPassword'),
  togglePassword: $('togglePassword'),
  authHint: $('authHint'),
  authError: $('authError'),
  authSubmit: $('authSubmit'),
  authSubmitLabel: $('authSubmitLabel'),
  authFineprint: $('authFineprint'),
  lockBtn: $('lockBtn'),
  meAvatar: $('meAvatar'),
  meName: $('meName'),
  newChatForm: $('newChatForm'),
  newChatInput: $('newChatInput'),
  newChatBtn: $('newChatBtn'),
  convos: $('convos'),
  emptyState: $('emptyState'),
  chatScreen: $('chatScreen'),
  backBtn: $('backBtn'),
  peerAvatar: $('peerAvatar'),
  peerName: $('peerName'),
  verifyBtn: $('verifyBtn'),
  messages: $('messages'),
  composer: $('composer'),
  messageInput: $('messageInput'),
  sendBtn: $('sendBtn'),
  verifyDialog: $('verifyDialog'),
  verifyMe: $('verifyMe'),
  verifyPeer: $('verifyPeer'),
  verifyPeerName: $('verifyPeerName'),
  safetyNumber: $('safetyNumber'),
  secureNote: $('secureNote'),
  secureNoteText: $('secureNoteText'),
  toast: $('toast'),
  authMethods: $('authMethods'),
  methodTabs: Array.from(document.querySelectorAll('.method-tab')),
  passphraseFields: $('passphraseFields'),
  passRules: $('passRules'),
  totpField: $('totpField'),
  authTotp: $('authTotp'),
  passkeyField: $('passkeyField'),
  twoFactorNote: $('twoFactorNote'),
  unlockForm: $('unlockForm'),
  unlockUsername: $('unlockUsername'),
  unlockPassword: $('unlockPassword'),
  unlockError: $('unlockError'),
  unlockSubmit: $('unlockSubmit'),
  unlockSubmitLabel: $('unlockSubmitLabel'),
  securityBtn: $('securityBtn'),
  securityDialog: $('securityDialog'),
};

const timeFmt = new Intl.DateTimeFormat(undefined, { hour: '2-digit', minute: '2-digit' });
const shortDateFmt = new Intl.DateTimeFormat(undefined, { month: 'short', day: 'numeric' });
const yearDateFmt = new Intl.DateTimeFormat(undefined, { month: 'short', day: 'numeric', year: 'numeric' });
const weekdayDateFmt = new Intl.DateTimeFormat(undefined, { weekday: 'short', month: 'short', day: 'numeric' });

const state = {
  token: null,
  me: null,
  peers: new Map(),
  messages: [],
  messagesById: new Map(),
  decrypted: new Map(),
  decrypting: new Map(),
  conversations: new Map(),
  active: null,
  drafts: new Map(),
  rt: null,
  rtGen: 0,
  pollTimer: null,
  sending: false,
  botThinking: false,
  botNotice: '',
  authMode: 'signin',
  authMethod: 'passphrase',
  authStep: 'first',
  pending: null,
  pendingWrap: null,
  authBusy: false,
  securityPanel: null,
};

let toastTimer = null;

class ApiError extends Error {
  constructor(message, status) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
  }
}

function storageGet(key) {
  try {
    return localStorage.getItem(key);
  } catch {
    return null;
  }
}

function storageSet(key, value) {
  try {
    localStorage.setItem(key, value);
  } catch {
    // Private browsing can block storage. Sign-in still works for this tab.
  }
}

async function api(path, { method = 'GET', body, auth = true } = {}) {
  const headers = {};
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  if (auth && state.token) headers.Authorization = `Bearer ${state.token}`;

  let response;
  try {
    response = await fetch(path, {
      method,
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
  } catch {
    throw new ApiError('Cannot reach the server. Check your connection and try again.', 0);
  }

  let data = null;
  if ((response.headers.get('content-type') || '').includes('application/json')) {
    try {
      data = await response.json();
    } catch {
      data = null;
    }
  }
  if (!response.ok) {
    throw new ApiError((data && data.error) || `Request failed (${response.status}).`, response.status);
  }
  return data;
}

function showToast(message) {
  ui.toast.hidden = false;
  ui.toast.textContent = message;
  ui.toast.classList.remove('show');
  void ui.toast.offsetWidth;
  ui.toast.classList.add('show');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => {
    ui.toast.hidden = true;
    ui.toast.classList.remove('show');
  }, 3800);
}

/* Auth screen */

const AUTH_METHOD_LABEL = { passphrase: 'Passphrase', passkey: 'Passkey', totp: 'Authenticator code' };
const AUTH_SUBMIT_LABEL = { passphrase: 'Unlock inbox', passkey: 'Continue with passkey', totp: 'Continue with code' };

function idleSubmitLabel() {
  if (state.authMode === 'register') return 'Create encrypted account';
  const label = AUTH_METHOD_LABEL[state.authMethod] || 'Continue';
  if (state.authStep === 'second') return `Confirm with ${label.toLowerCase()}`;
  return AUTH_SUBMIT_LABEL[state.authMethod] || 'Continue';
}

function updateRules() {
  for (const rule of passphraseRules(ui.authPassword.value)) {
    const item = ui.passRules.querySelector(`[data-rule="${rule.id}"]`);
    if (item) item.classList.toggle('ok', rule.ok);
  }
}

function applyAuthMethod() {
  const register = state.authMode === 'register';
  const method = register ? 'passphrase' : state.authMethod;
  const second = state.authStep === 'second';
  for (const tab of ui.methodTabs) {
    const active = tab.dataset.method === method;
    tab.classList.toggle('is-active', active);
    tab.setAttribute('aria-selected', String(active));
    tab.disabled = second && Boolean(state.pending) && !state.pending.methods.includes(tab.dataset.method);
  }
  ui.passphraseFields.hidden = method !== 'passphrase';
  ui.totpField.hidden = method !== 'totp';
  ui.passkeyField.hidden = method !== 'passkey';
  ui.passRules.hidden = !register;
  ui.authPassword.autocomplete = register ? 'new-password' : 'current-password';
  ui.authPassword.placeholder = register ? 'e.g. Sunset-Harbor-42' : 'Your passphrase';
  ui.authHint.textContent = register
    ? 'Mix capitals, lowercase letters, numbers, and symbols.'
    : 'Your passphrase never leaves this browser.';
  ui.authSubmitLabel.textContent = idleSubmitLabel();
  ui.twoFactorNote.hidden = !second;
  if (second) ui.twoFactorNote.textContent = 'Two-factor authentication is on. Confirm with another method.';
  if (register) updateRules();
}

function resetAuthFlow() {
  state.authStep = 'first';
  state.pending = null;
  state.pendingWrap = null;
  state.authMethod = 'passphrase';
  ui.authForm.hidden = false;
  ui.unlockForm.hidden = true;
  ui.authUsername.readOnly = false;
  ui.authTotp.value = '';
  ui.unlockPassword.value = '';
  ui.unlockError.hidden = true;
  hideAuthError();
  for (const tab of ui.methodTabs) tab.disabled = false;
}

function setAuthMode(mode) {
  state.authMode = mode;
  const signIn = mode === 'signin';
  resetAuthFlow();

  ui.tabSignIn.classList.toggle('is-active', signIn);
  ui.tabRegister.classList.toggle('is-active', !signIn);
  ui.tabSignIn.setAttribute('aria-selected', String(signIn));
  ui.tabRegister.setAttribute('aria-selected', String(!signIn));

  ui.authTitle.textContent = signIn ? 'Welcome back' : 'Create your account';
  ui.authSubtitle.textContent = signIn
    ? 'Pick a sign-in method below.'
    : 'Pick a username and passphrase. Your keys are made here, in this browser.';
  ui.authMethods.hidden = !signIn;
  ui.authFineprint.textContent = signIn
    ? 'Your private key is decrypted locally. The server cannot read your messages.'
    : 'The server stores your public key and an encrypted backup of your private key — never your passphrase.';

  ui.authPassword.value = '';
  ui.authPassword.type = 'password';
  ui.togglePassword.textContent = 'Show';
  ui.togglePassword.setAttribute('aria-label', 'Show passphrase');
  ui.togglePassword.setAttribute('aria-pressed', 'false');
  applyAuthMethod();
}

function showAuthError(message) {
  ui.authError.textContent = message;
  ui.authError.hidden = false;
}

function hideAuthError() {
  ui.authError.hidden = true;
  ui.authError.textContent = '';
}

function setAuthBusy(busy) {
  state.authBusy = busy;
  ui.authUsername.disabled = busy;
  ui.authPassword.disabled = busy;
  ui.togglePassword.disabled = busy;
  ui.tabSignIn.disabled = busy;
  ui.tabRegister.disabled = busy;
  ui.authSubmit.disabled = busy;
  if (busy) {
    ui.authSubmitLabel.textContent = state.authMode === 'register' ? 'Creating your keys…' : 'Checking…';
  } else {
    ui.authSubmitLabel.textContent = idleSubmitLabel();
  }
}

function normalizeHandleInput(input) {
  const position = input.selectionStart;
  const clean = input.value.toLowerCase().replace(/\s+/g, '');
  if (clean === input.value) return;
  input.value = clean;
  try {
    input.setSelectionRange(position, position);
  } catch {
    // The input type may not support selection in every browser.
  }
}

async function handleAuthSubmit(event) {
  event.preventDefault();
  if (state.authBusy) return;
  hideAuthError();

  const register = state.authMode === 'register';
  const username = normalizeUsername(ui.authUsername.value);
  const passphrase = ui.authPassword.value;
  ui.authUsername.value = username;

  if (!isValidUsername(username)) {
    showAuthError('Use 3–20 characters: lowercase letters, numbers, or underscores.');
    ui.authUsername.focus();
    return;
  }

  if (register) {
    const problems = passphraseProblems(passphrase);
    if (problems.length > 0) {
      showAuthError(`Your passphrase needs ${problems.join(', ')}.`);
      ui.authPassword.focus();
      return;
    }
  } else if (state.authMethod === 'passphrase') {
    if (!passphrase) {
      showAuthError('Enter your passphrase.');
      ui.authPassword.focus();
      return;
    }
  } else if (state.authMethod === 'totp') {
    if (!/^\d{6}$/.test(ui.authTotp.value.replace(/\s+/g, ''))) {
      showAuthError('Enter the 6-digit code from your authenticator app.');
      ui.authTotp.focus();
      return;
    }
  }

  setAuthBusy(true);
  try {
    if (register) {
      const identity = await prepareNewIdentity(passphrase, username);
      const data = await api('/api/register', {
        method: 'POST',
        auth: false,
        body: {
          username,
          kdf: identity.kdf,
          authKey: identity.authKeyB64,
          publicKey: identity.publicKeyB64,
          keyBackup: identity.keyBackup,
        },
      });
      await startSession(data.token, {
        username: data.user.username,
        publicKeyB64: data.user.publicKey,
        publicKey: identity.publicKey,
        privateKey: identity.privateKey,
      });
    } else if (state.authMethod === 'passphrase') {
      const params = await api(`/api/auth/params?username=${encodeURIComponent(username)}`, { auth: false });
      const { authKeyB64, wrapKey } = await deriveLoginKeys(passphrase, params.kdf);
      const data = await api('/api/login', {
        method: 'POST',
        auth: false,
        body: { username, authKey: authKeyB64, ticket: state.pending ? state.pending.ticket : undefined },
      });
      await afterFactor(data, wrapKey);
    } else if (state.authMethod === 'totp') {
      const data = await api('/api/totp/login', {
        method: 'POST',
        auth: false,
        body: { username, code: ui.authTotp.value, ticket: state.pending ? state.pending.ticket : undefined },
      });
      await afterFactor(data, null);
    } else {
      await loginWithPasskey(username);
    }
  } catch (error) {
    showAuthError(friendlyAuthError(error));
  } finally {
    setAuthBusy(false);
  }
}

function friendlyAuthError(error) {
  if (error instanceof ApiError) return error.message;
  if (error && ['InvalidStateError', 'NotAllowedError', 'AbortError', 'NotSupportedError', 'SecurityError'].includes(error.name)) {
    return passkeyErrorMessage(error);
  }
  return (error && error.message) || 'Something went wrong. Try again.';
}

function focusAuthInput() {
  if (state.authMethod === 'passphrase') ui.authPassword.focus();
  else if (state.authMethod === 'totp') ui.authTotp.focus();
  else ui.authSubmit.focus();
}

async function loginWithPasskey(username) {
  const beginBody = state.pending ? { username, ticket: state.pending.ticket } : { username };
  const options = await api('/api/passkey/begin', { method: 'POST', auth: false, body: beginBody });
  let credential;
  try {
    credential = await getPasskeyCredential(options);
  } catch (error) {
    showAuthError(passkeyErrorMessage(error));
    return;
  }
  const data = await api('/api/passkey/finish', {
    method: 'POST',
    auth: false,
    body: { ticket: options.ticket, credential },
  });
  await afterFactor(data, null);
}

async function afterFactor(data, wrapKey) {
  if (data && data.twoFactor) {
    state.authStep = 'second';
    state.pending = {
      ticket: data.ticket,
      username: data.user.username,
      methods: Array.isArray(data.methods) ? data.methods : [],
    };
    if (wrapKey) state.pendingWrap = wrapKey;
    const nextMethod = state.pending.methods.includes(state.authMethod) ? state.authMethod : state.pending.methods[0];
    state.authMethod = nextMethod || 'passphrase';
    ui.authUsername.value = data.user.username;
    ui.authUsername.readOnly = true;
    ui.authPassword.value = '';
    ui.authTotp.value = '';
    ui.authTitle.textContent = 'Second step';
    ui.authSubtitle.textContent = 'Two-factor authentication is on. Confirm with another method.';
    hideAuthError();
    applyAuthMethod();
    focusAuthInput();
    return;
  }
  await finishLogin(data, wrapKey || state.pendingWrap);
}

async function finishLogin(data, wrapKey) {
  const username = data.user.username;
  state.pending = null;
  state.pendingWrap = null;
  state.authStep = 'first';
  if (!wrapKey) {
    showUnlockStep(data);
    return;
  }
  let privateKey;
  try {
    privateKey = await decryptIdentity(wrapKey, username, data.keyBackup);
  } catch {
    showUnlockStep(data);
    return;
  }
  const publicKey = await importPublicKey(data.user.publicKey);
  await startSession(data.token, {
    username,
    publicKeyB64: data.user.publicKey,
    publicKey,
    privateKey,
  });
}

function showUnlockStep(data) {
  state.authStep = 'unlock';
  state.pending = { token: data.token, user: data.user, kdf: data.kdf, keyBackup: data.keyBackup };
  ui.authForm.hidden = true;
  ui.authMethods.hidden = true;
  ui.unlockForm.hidden = false;
  ui.unlockUsername.textContent = data.user.username;
  ui.unlockPassword.value = '';
  ui.unlockError.hidden = true;
  ui.authTitle.textContent = 'Unlock your messages';
  ui.authSubtitle.textContent = 'Your passphrase decrypts your messages in this browser.';
  ui.unlockPassword.focus();
}

async function handleUnlockSubmit(event) {
  event.preventDefault();
  const pending = state.pending;
  if (!pending || state.authStep !== 'unlock' || state.authBusy) return;
  const passphrase = ui.unlockPassword.value;
  if (!passphrase) {
    ui.unlockError.textContent = 'Enter your passphrase.';
    ui.unlockError.hidden = false;
    return;
  }
  state.authBusy = true;
  ui.unlockSubmit.disabled = true;
  ui.unlockSubmitLabel.textContent = 'Unlocking…';
  ui.unlockError.hidden = true;
  try {
    const { wrapKey } = await deriveLoginKeys(passphrase, pending.kdf);
    let privateKey;
    try {
      privateKey = await decryptIdentity(wrapKey, pending.user.username, pending.keyBackup);
    } catch {
      throw new Error('Could not unlock your messages. Check your passphrase and try again.');
    }
    const publicKey = await importPublicKey(pending.user.publicKey);
    await startSession(pending.token, {
      username: pending.user.username,
      publicKeyB64: pending.user.publicKey,
      publicKey,
      privateKey,
    });
  } catch (error) {
    ui.unlockError.textContent = (error && error.message) || 'Could not unlock your messages.';
    ui.unlockError.hidden = false;
  } finally {
    state.authBusy = false;
    ui.unlockSubmit.disabled = false;
    ui.unlockSubmitLabel.textContent = 'Unlock messages';
  }
}

/* View and session control */

function showAuthView(lastUsername = '') {
  ui.appView.hidden = true;
  ui.authView.hidden = false;
  document.body.classList.remove('in-app');
  document.title = 'Hush — private messenger';
  setAuthMode('signin');
  ui.authUsername.value = lastUsername;
  window.scrollTo(0, 0);
  if (lastUsername) ui.authPassword.focus();
  else ui.authUsername.focus();
}

function showAppView() {
  ui.authView.hidden = true;
  ui.appView.hidden = false;
  document.body.classList.add('in-app');
  document.title = `Hush — @${state.me.username}`;
}

function resetChatState() {
  stopSocket();
  state.peers.clear();
  state.messages = [];
  state.messagesById.clear();
  state.decrypted.clear();
  state.decrypting.clear();
  state.conversations.clear();
  state.active = null;
  state.drafts.clear();
  state.sending = false;
  state.botThinking = false;
  state.botNotice = '';

  ui.sendBtn.disabled = false;
  ui.messageInput.value = '';
  ui.messageInput.style.height = 'auto';
  ui.newChatInput.value = '';
  ui.newChatBtn.disabled = false;
  ui.convos.replaceChildren();
  ui.appView.classList.remove('has-chat');
  ui.chatScreen.hidden = true;
  ui.emptyState.hidden = false;
  ui.peerName.textContent = '';
  ui.peerAvatar.textContent = '';
  ui.messages.replaceChildren();
  if (ui.verifyDialog.open) ui.verifyDialog.close();
  if (ui.securityDialog.open) ui.securityDialog.close();
  ui.safetyNumber.replaceChildren();
}

async function startSession(token, identity) {
  stopSocket();
  resetChatState();
  state.token = token;
  state.me = identity;
  storageSet('hush:last-username', identity.username);

  ui.meName.textContent = identity.username;
  ui.meAvatar.className = 'avatar avatar-me';
  ui.meAvatar.textContent = initialOf(identity.username);

  showAppView();
  restoreBotChat();

  try {
    await syncMessages({ markUnread: false });
  } catch (error) {
    if (state.me !== identity) return;
    if (error instanceof ApiError && error.status === 401) {
      lockApp(error.message);
      return;
    }
    showToast('Connected, but your history could not load.');
  }
  if (state.me === identity) connectSocket();
}

function signOut({ callServer = true, message = '' } = {}) {
  const token = state.token;
  const last = (state.me && state.me.username) || storageGet('hush:last-username') || '';
  stopSocket();

  if (callServer && token) {
    fetch('/api/logout', {
      method: 'POST',
      headers: { Authorization: `Bearer ${token}` },
    }).catch(() => {});
  }

  state.token = null;
  state.me = null;
  resetChatState();
  if (last) storageSet('hush:last-username', last);
  showAuthView(last);
  if (message) showToast(message);
}

function lockApp(message) {
  if (!state.token && !state.me) return;
  signOut({ callServer: false, message });
}

/* Peers and decryption */

function initialOf(username) {
  return (username || '?').trim().charAt(0).toUpperCase() || '?';
}

function colorIndex(username) {
  let total = 0;
  for (let i = 0; i < username.length; i += 1) total += username.charCodeAt(i);
  return total % 6;
}

function makeAvatar(username, extraClass = '') {
  const avatar = document.createElement('div');
  avatar.className = `avatar color-${colorIndex(username)} ${extraClass}`.trim();
  avatar.textContent = initialOf(username);
  avatar.setAttribute('aria-hidden', 'true');
  return avatar;
}

function storePeer(username, publicKeyB64) {
  let peer = state.peers.get(username);
  if (!peer) {
    peer = { username, publicKeyB64, publicKeyPromise: null };
    state.peers.set(username, peer);
  } else if (peer.publicKeyB64 !== publicKeyB64) {
    peer.publicKeyB64 = publicKeyB64;
    peer.publicKeyPromise = null;
  }
  return peer;
}

async function ensurePeerLoaded(username) {
  const known = state.peers.get(username);
  if (known) return known;
  const data = await api(`/api/users/${encodeURIComponent(username)}`);
  return storePeer(data.user.username, data.user.publicKey);
}

function getPeerCryptoKey(peer) {
  if (!peer.publicKeyPromise) {
    peer.publicKeyPromise = importPublicKey(peer.publicKeyB64).catch((error) => {
      peer.publicKeyPromise = null;
      throw error;
    });
  }
  return peer.publicKeyPromise;
}

function otherUser(message) {
  return message.from === state.me.username ? message.to : message.from;
}

function decryptFor(message) {
  if (state.decrypted.has(message.id)) return Promise.resolve(state.decrypted.get(message.id));
  if (state.decrypting.has(message.id)) return state.decrypting.get(message.id);

  const me = state.me;
  const pending = (async () => {
    let result;
    try {
      if (!me) throw new Error('Signed out.');
      const peerName = message.from === me.username ? message.to : message.from;
      const peer = await ensurePeerLoaded(peerName);
      const theirPublicKey = await getPeerCryptoKey(peer);
      const text = await decryptMessage({
        message,
        myPrivateKey: me.privateKey,
        theirPublicKey,
      });
      result = { text };
    } catch {
      result = { error: 'This message could not be decrypted.' };
    }
    state.decrypted.set(message.id, result);
    state.decrypting.delete(message.id);
    return result;
  })();

  state.decrypting.set(message.id, pending);
  return pending;
}

/* Messages and conversations */

function compareMessages(a, b) {
  return a.createdAt - b.createdAt || a.id.localeCompare(b.id);
}

function ensureConversation(peerName) {
  let conversation = state.conversations.get(peerName);
  if (!conversation) {
    conversation = { username: peerName, unread: 0, openedAt: Date.now(), lastMessageId: null };
    state.conversations.set(peerName, conversation);
  }
  return conversation;
}

function updateLastMessage(conversation, message) {
  const last = conversation.lastMessageId ? state.messagesById.get(conversation.lastMessageId) : null;
  if (!last || compareMessages(message, last) >= 0) conversation.lastMessageId = message.id;
}

async function syncMessages({ markUnread = false } = {}) {
  const tokenAtStart = state.token;
  const me = state.me;
  if (!me || !tokenAtStart) return;

  const data = await api('/api/messages');
  if (state.token !== tokenAtStart || state.me !== me) return;

  for (const [name, publicKey] of Object.entries((data && data.peers) || {})) {
    if (name !== me.username) storePeer(name, publicKey);
  }

  const fresh = [];
  for (const message of (data && data.messages) || []) {
    if (!message || typeof message.id !== 'string') continue;
    if (message.from !== me.username && message.to !== me.username) continue;
    if (state.messagesById.has(message.id)) continue;
    state.messagesById.set(message.id, message);
    state.messages.push(message);
    fresh.push(message);
  }
  state.messages.sort(compareMessages);

  for (const message of fresh) {
    if (state.token !== tokenAtStart || state.me !== me) return;
    const peerName = message.from === me.username ? message.to : message.from;
    const conversation = ensureConversation(peerName);
    updateLastMessage(conversation, message);
    await decryptFor(message);
    if (state.token !== tokenAtStart || state.me !== me) return;
    if (markUnread && peerName !== state.active && message.from !== me.username) {
      conversation.unread += 1;
    }
  }

  renderConversations();
  if (state.active) renderChat({ bottom: true });
}

async function handleIncomingMessage(message, { markUnread = true } = {}) {
  const me = state.me;
  if (!me || !message || typeof message.id !== 'string') return;
  if (message.from !== me.username && message.to !== me.username) return;
  if (state.messagesById.has(message.id)) return;

  const peerName = message.from === me.username ? message.to : message.from;
  if (!peerName || peerName === me.username) return;

  state.messagesById.set(message.id, message);
  state.messages.push(message);
  state.messages.sort(compareMessages);

  const conversation = ensureConversation(peerName);
  updateLastMessage(conversation, message);

  const nearBottom = ui.messages.scrollHeight - ui.messages.scrollTop - ui.messages.clientHeight < 140;
  const isOwn = message.from === me.username;

  await decryptFor(message);
  if (state.me !== me) return;

  if (state.active === peerName) {
    renderChat({ bottom: isOwn || nearBottom });
  } else if (markUnread && !isOwn) {
    conversation.unread += 1;
  }
  renderConversations();
}

function sameDay(a, b) {
  return a.getFullYear() === b.getFullYear()
    && a.getMonth() === b.getMonth()
    && a.getDate() === b.getDate();
}

function dayKey(timestamp) {
  const date = new Date(timestamp);
  return `${date.getFullYear()}-${date.getMonth()}-${date.getDate()}`;
}

function dayLabel(timestamp) {
  const date = new Date(timestamp);
  const now = new Date();
  if (sameDay(date, now)) return 'Today';
  const yesterday = new Date(now);
  yesterday.setDate(now.getDate() - 1);
  if (sameDay(date, yesterday)) return 'Yesterday';
  if (date.getFullYear() === now.getFullYear()) return weekdayDateFmt.format(date);
  return yearDateFmt.format(date);
}

function formatListTime(timestamp) {
  const date = new Date(timestamp);
  const now = new Date();
  if (sameDay(date, now)) return timeFmt.format(date);
  const yesterday = new Date(now);
  yesterday.setDate(now.getDate() - 1);
  if (sameDay(date, yesterday)) return 'Yesterday';
  if (date.getFullYear() === now.getFullYear()) return shortDateFmt.format(date);
  return yearDateFmt.format(date);
}

function renderConversations() {
  const items = Array.from(state.conversations.values())
    .map((conversation) => {
      const last = conversation.lastMessageId ? state.messagesById.get(conversation.lastMessageId) : null;
      const timeAt = last ? last.createdAt : conversation.openedAt;
      const sortAt = last ? last.createdAt : (conversation.isBot ? Number.MAX_SAFE_INTEGER : conversation.openedAt);
      return { conversation, last, sortAt, timeAt };
    })
    .sort((a, b) => b.sortAt - a.sortAt);

  const fragment = document.createDocumentFragment();
  if (items.length === 0) {
    const empty = document.createElement('p');
    empty.className = 'convos-empty';
    empty.textContent = 'No chats yet. Start one above with a username.';
    fragment.append(empty);
  }

  for (const { conversation, last, timeAt } of items) {
    const active = conversation.username === state.active;
    const button = document.createElement('button');
    button.type = 'button';
    button.className = `convo${active ? ' is-active' : ''}`;
    if (active) button.setAttribute('aria-current', 'true');
    button.addEventListener('click', () => openConversation(conversation.username));

    const avatar = makeAvatar(conversation.username);
    if (conversation.isBot) {
      avatar.textContent = 'AI';
      avatar.classList.add('avatar-bot');
    }
    const main = document.createElement('span');
    main.className = 'convo-main';
    const name = document.createElement('span');
    name.className = 'convo-name';
    name.textContent = conversation.isBot ? BOT_TITLE : conversation.username;
    const preview = document.createElement('span');
    preview.className = 'convo-preview';

    if (last) {
      const entry = state.decrypted.get(last.id);
      let text;
      if (!entry) text = 'Decrypting…';
      else if (entry.error) text = 'Encrypted message';
      else text = entry.text.replace(/\s+/g, ' ').trim() || 'Empty message';
      const prefix = state.me && last.from === state.me.username ? 'You: ' : '';
      preview.textContent = prefix + text;
    } else {
      preview.textContent = 'No messages yet';
    }
    main.append(name, preview);

    const side = document.createElement('span');
    side.className = 'convo-side';
    const time = document.createElement('span');
    time.className = 'convo-time';
    time.textContent = formatListTime(timeAt);
    side.append(time);
    if (conversation.unread > 0) {
      const badge = document.createElement('span');
      badge.className = 'unread';
      badge.textContent = conversation.unread > 99 ? '99+' : String(conversation.unread);
      badge.setAttribute('aria-label', `${conversation.unread} unread messages`);
      side.append(badge);
    }

    button.append(avatar, main, side);
    fragment.append(button);
  }

  ui.convos.replaceChildren(fragment);
}

function makeBotNoteRow(text, extraClass) {
  const row = document.createElement('div');
  row.className = 'msg-row';
  const bubble = document.createElement('div');
  bubble.className = 'bubble bubble-note';
  const body = document.createElement('div');
  body.className = `bubble-text ${extraClass}`;
  body.textContent = text;
  bubble.append(body);
  row.append(bubble);
  return row;
}

function renderMessages({ bottom = false } = {}) {
  const peerName = state.active;
  if (!peerName || !state.me) return;
  const meName = state.me.username;
  const isBot = peerName === BOT_USERNAME;
  const list = state.messages.filter((message) => message.from === peerName || message.to === peerName);

  const fragment = document.createDocumentFragment();
  if (list.length === 0) {
    const empty = document.createElement('div');
    empty.className = 'messages-empty';
    const strong = document.createElement('strong');
    strong.textContent = isBot
      ? `This is your chat with ${BOT_TITLE}.`
      : `This is the start of your chat with @${peerName}.`;
    const note = document.createElement('span');
    note.textContent = isBot
      ? 'Ask about Hush, or just say hello. This chat is not end-to-end encrypted and stays in this browser.'
      : 'Say hello. Only the two of you can read what you send.';
    empty.append(strong, note);
    fragment.append(empty);
  }

  let lastDay = null;
  let previousFrom = null;
  let previousAt = 0;

  for (const message of list) {
    const day = dayKey(message.createdAt);
    if (day !== lastDay) {
      const separator = document.createElement('div');
      separator.className = 'day-sep';
      separator.setAttribute('role', 'separator');
      separator.textContent = dayLabel(message.createdAt);
      fragment.append(separator);
      lastDay = day;
      previousFrom = null;
      previousAt = 0;
    }

    const mine = message.from === meName;
    const grouped = previousFrom === message.from && message.createdAt - previousAt < 5 * 60 * 1000;
    const entry = state.decrypted.get(message.id);

    const row = document.createElement('div');
    row.className = `msg-row${mine ? ' mine' : ''}${grouped ? ' grouped' : ''}${entry && entry.error ? ' failed' : ''}`;
    row.dataset.id = message.id;

    const bubble = document.createElement('div');
    bubble.className = 'bubble';
    const text = document.createElement('div');
    text.className = 'bubble-text';
    if (!entry) {
      text.textContent = 'Decrypting…';
      text.classList.add('is-pending');
    } else if (entry.error) {
      text.textContent = entry.error;
    } else {
      text.textContent = entry.text;
    }
    const meta = document.createElement('div');
    meta.className = 'msg-meta';
    meta.textContent = timeFmt.format(new Date(message.createdAt));

    bubble.append(text, meta);
    row.append(bubble);
    fragment.append(row);

    previousFrom = message.from;
    previousAt = message.createdAt;
  }

  if (isBot && state.botThinking) {
    fragment.append(makeBotNoteRow('Thinking…', 'is-pending'));
  } else if (isBot && state.botNotice) {
    fragment.append(makeBotNoteRow(state.botNotice, 'is-note'));
  }

  ui.messages.replaceChildren(fragment);
  if (bottom) ui.messages.scrollTop = ui.messages.scrollHeight;
}

function renderChat({ bottom = false } = {}) {
  const peerName = state.active;
  if (!peerName) {
    ui.emptyState.hidden = false;
    ui.chatScreen.hidden = true;
    return;
  }

  const isBot = peerName === BOT_USERNAME;
  ui.emptyState.hidden = true;
  ui.chatScreen.hidden = false;
  ui.peerName.textContent = isBot ? BOT_TITLE : peerName;
  ui.peerAvatar.className = `avatar avatar-peer color-${colorIndex(peerName)}`;
  ui.peerAvatar.textContent = isBot ? 'AI' : initialOf(peerName);
  ui.verifyBtn.hidden = isBot;
  ui.secureNote.classList.toggle('is-bot', isBot);
  ui.secureNoteText.textContent = isBot ? 'AI assistant · not encrypted' : 'End-to-end encrypted';
  renderMessages({ bottom });
}

function openConversation(username) {
  if (!state.conversations.has(username)) return;
  if (state.active && state.active !== username) {
    state.drafts.set(state.active, ui.messageInput.value);
  }
  state.active = username;
  state.botNotice = '';
  state.conversations.get(username).unread = 0;
  if (!state.drafts.has(username)) state.drafts.set(username, '');
  ui.messageInput.value = state.drafts.get(username) || '';
  ui.appView.classList.add('has-chat');
  renderConversations();
  renderChat({ bottom: true });
  autoGrow();
  ui.messageInput.focus({ preventScroll: true });
}

function closeConversation() {
  if (state.active) state.drafts.set(state.active, ui.messageInput.value);
  state.active = null;
  ui.appView.classList.remove('has-chat');
  renderConversations();
  renderChat();
}

/* Composer */

function autoGrow() {
  ui.messageInput.style.height = 'auto';
  const nextHeight = Math.min(ui.messageInput.scrollHeight, 160);
  ui.messageInput.style.height = `${Math.max(nextHeight, 38)}px`;
}

function setSending(sending) {
  state.sending = sending;
  ui.sendBtn.disabled = sending;
  ui.composer.classList.toggle('is-sending', sending);
}

async function handleSend(event) {
  event.preventDefault();
  if (state.sending || !state.active || !state.me) return;

  const me = state.me;
  const peerName = state.active;
  const rawValue = ui.messageInput.value;
  const text = rawValue.replace(/\r\n/g, '\n').trim();
  if (!text) return;
  if (text.length > MAX_MESSAGE_LENGTH) {
    showToast('Messages can be up to 4,000 characters.');
    return;
  }

  if (peerName === BOT_USERNAME) {
    await handleBotSend(text, rawValue, peerName);
    return;
  }

  const peer = state.peers.get(peerName);
  if (!peer) {
    showToast('This contact is not available.');
    return;
  }

  setSending(true);
  try {
    const theirPublicKey = await getPeerCryptoKey(peer);
    const id = globalThis.crypto.randomUUID();
    const encrypted = await encryptMessage({
      id,
      text,
      from: me.username,
      to: peerName,
      myPrivateKey: me.privateKey,
      theirPublicKey,
    });
    const data = await api('/api/messages', { method: 'POST', body: encrypted });
    if (state.me !== me) return;

    if (state.drafts.get(peerName) === rawValue) {
      state.drafts.delete(peerName);
      if (state.active === peerName && ui.messageInput.value === rawValue) {
        ui.messageInput.value = '';
        autoGrow();
      }
    }

    await handleIncomingMessage(data.message, { markUnread: false });
    if (state.me === me && state.active === peerName) ui.messageInput.focus();
  } catch (error) {
    if (state.me !== me) return;
    if (error instanceof ApiError && error.status === 401) {
      lockApp(error.message);
    } else {
      showToast(error instanceof ApiError ? error.message : 'Could not send your message. Check your connection and try again.');
    }
  } finally {
    if (state.me === me) setSending(false);
  }
}

async function handleNewChat(event) {
  event.preventDefault();
  if (!state.me) return;
  const username = normalizeUsername(ui.newChatInput.value);
  ui.newChatInput.value = username;

  if (!isValidUsername(username)) {
    showToast('Usernames are 3–20 characters: lowercase letters, numbers, or underscores.');
    return;
  }
  if (username === state.me.username) {
    showToast('That is your own username. Pick someone else.');
    return;
  }

  ui.newChatBtn.disabled = true;
  try {
    if (!state.peers.has(username)) {
      const data = await api(`/api/users/${encodeURIComponent(username)}`);
      storePeer(data.user.username, data.user.publicKey);
    }
    ensureConversation(username);
    ui.newChatInput.value = '';
    openConversation(username);
  } catch (error) {
    if (error instanceof ApiError && error.status === 401) {
      lockApp(error.message);
    } else {
      showToast(error instanceof ApiError ? error.message : 'Could not start that chat.');
    }
  } finally {
    ui.newChatBtn.disabled = false;
  }
}

/* Built-in assistant chat. History stays in this browser only. */

function botStorageKey() {
  return `hush:bot:${state.me.username}`;
}

function saveBotHistory() {
  if (!state.me) return;
  const me = state.me.username;
  const items = state.messages
    .filter((message) => message.from === BOT_USERNAME || message.to === BOT_USERNAME)
    .slice(-BOT_STORED_MESSAGES)
    .map((message) => {
      const entry = state.decrypted.get(message.id);
      return {
        id: message.id,
        role: message.from === me ? 'user' : 'bot',
        text: entry && typeof entry.text === 'string' ? entry.text : '',
        at: message.createdAt,
      };
    });
  try {
    localStorage.setItem(botStorageKey(), JSON.stringify(items));
  } catch {
    // Storage can be blocked or full. The chat still works in this tab.
  }
}

function addBotMessage(role, text, { id = globalThis.crypto.randomUUID(), at = Date.now(), persist = true } = {}) {
  if (!state.me) return null;
  const me = state.me.username;
  const message = {
    id,
    from: role === 'user' ? me : BOT_USERNAME,
    to: role === 'user' ? BOT_USERNAME : me,
    createdAt: at,
  };
  state.messagesById.set(message.id, message);
  state.messages.push(message);
  state.messages.sort(compareMessages);
  state.decrypted.set(message.id, { text });
  const conversation = ensureConversation(BOT_USERNAME);
  updateLastMessage(conversation, message);
  if (persist) saveBotHistory();
  return message;
}

function ensureBotConversation() {
  const conversation = ensureConversation(BOT_USERNAME);
  conversation.isBot = true;
  return conversation;
}

function restoreBotChat() {
  if (!state.me) return;
  ensureBotConversation();
  let stored = [];
  try {
    const parsed = JSON.parse(localStorage.getItem(botStorageKey()) || '[]');
    if (Array.isArray(parsed)) stored = parsed;
  } catch {
    stored = [];
  }
  for (const item of stored.slice(-BOT_STORED_MESSAGES)) {
    if (!item || typeof item.id !== 'string' || typeof item.text !== 'string') continue;
    if (item.role !== 'user' && item.role !== 'bot') continue;
    addBotMessage(item.role, item.text, { id: item.id, at: Number(item.at) || Date.now(), persist: false });
  }
  renderConversations();
}

function botContext() {
  if (!state.me) return [];
  const me = state.me.username;
  return state.messages
    .filter((message) => message.from === BOT_USERNAME || message.to === BOT_USERNAME)
    .slice(-BOT_CONTEXT_MESSAGES)
    .map((message) => {
      const entry = state.decrypted.get(message.id);
      return {
        role: message.from === me ? 'user' : 'assistant',
        content: entry && typeof entry.text === 'string' ? entry.text : '',
      };
    })
    .filter((item) => item.content);
}

async function handleBotSend(text, rawValue, peerName) {
  const me = state.me;
  state.botNotice = '';
  setSending(true);
  state.botThinking = true;
  addBotMessage('user', text);
  if (state.drafts.get(peerName) === rawValue) {
    state.drafts.delete(peerName);
    if (state.active === peerName && ui.messageInput.value === rawValue) {
      ui.messageInput.value = '';
      autoGrow();
    }
  }
  renderConversations();
  renderChat({ bottom: true });

  try {
    const data = await api('/api/assistant', { method: 'POST', body: { messages: botContext() } });
    if (state.me !== me) return;
    const reply = String((data && data.reply) || '').trim();
    addBotMessage('bot', reply || 'I could not answer that. Try again.');
  } catch (error) {
    if (state.me !== me) return;
    if (error instanceof ApiError && error.status === 401) {
      state.botThinking = false;
      lockApp(error.message);
      return;
    }
    state.botNotice = (error instanceof ApiError && error.message)
      || 'The assistant could not answer right now. Try again.';
  } finally {
    if (state.me === me) {
      state.botThinking = false;
      setSending(false);
    }
  }
  if (state.me !== me) return;
  renderConversations();
  if (state.active === peerName) {
    renderChat({ bottom: true });
    ui.messageInput.focus();
  }
}

/* Safety number dialog */

async function openVerifyDialog() {
  if (!state.active || !state.me || state.active === BOT_USERNAME) return;
  const peerName = state.active;
  const peer = state.peers.get(peerName);
  if (!peer) return;

  ui.verifyMe.textContent = `@${state.me.username}`;
  ui.verifyPeer.textContent = `@${peerName}`;
  ui.verifyPeerName.textContent = `@${peerName}`;
  ui.safetyNumber.replaceChildren();
  const loading = document.createElement('span');
  loading.className = 'safety-loading';
  loading.textContent = 'Calculating…';
  ui.safetyNumber.append(loading);
  if (!ui.verifyDialog.open) ui.verifyDialog.showModal();

  try {
    const groups = await computeSafetyNumber(state.me.username, state.me.publicKeyB64, peerName, peer.publicKeyB64);
    if (!state.me || state.active !== peerName) {
      if (ui.verifyDialog.open) ui.verifyDialog.close();
      return;
    }
    const cells = groups.map((group) => {
      const cell = document.createElement('span');
      cell.textContent = group;
      return cell;
    });
    ui.safetyNumber.replaceChildren(...cells);
  } catch {
    ui.safetyNumber.textContent = 'Could not compute the safety number.';
  }
}

/* Realtime connection */

// Live delivery uses one realtime room per user. A slow poll runs as a
// fallback, so messages still arrive if the socket is down.
const POLL_INTERVAL_MS = 12000;

function connectSocket() {
  if (!state.token || !state.me) return;
  stopSocket();

  const gen = state.rtGen;
  const me = state.me;
  const token = state.token;
  const room = `user:${me.username}`;

  state.rt = connectRealtime({
    ticketUrl: '/api/realtime/ticket',
    room,
    headers: () => ({ Authorization: `Bearer ${token}` }),
    onStatus(status) {
      if (state.rtGen !== gen) return;
      if (status === 'unauthorized') lockApp('Your session has ended. Sign in again.');
    },
    onMessage(message) {
      if (state.rtGen !== gen) return;
      if (message.type === 'ready') {
        syncMessages({ markUnread: true }).catch((error) => {
          if (error instanceof ApiError && error.status === 401) lockApp(error.message);
        });
      } else if (message.type === 'broadcast' && message.event === 'message' && message.data && message.data.message) {
        handleIncomingMessage(message.data.message).catch(() => {});
      }
    },
  });

  state.pollTimer = setInterval(() => {
    if (state.me !== me || state.token !== token) return;
    syncMessages({ markUnread: true }).catch((error) => {
      if (error instanceof ApiError && error.status === 401) lockApp(error.message);
    });
  }, POLL_INTERVAL_MS);
}

function stopSocket() {
  state.rtGen += 1;
  clearInterval(state.pollTimer);
  state.pollTimer = null;
  const connection = state.rt;
  state.rt = null;
  if (connection) {
    try {
      connection.close();
    } catch {
      // Already closed.
    }
  }
}

/* Wiring */

function bindEvents() {
  ui.tabSignIn.addEventListener('click', () => {
    if (!state.authBusy) setAuthMode('signin');
  });
  ui.tabRegister.addEventListener('click', () => {
    if (!state.authBusy) setAuthMode('register');
  });

  ui.authUsername.addEventListener('input', () => {
    normalizeHandleInput(ui.authUsername);
    hideAuthError();
  });
  ui.authPassword.addEventListener('input', hideAuthError);

  for (const tab of ui.methodTabs) {
    tab.addEventListener('click', () => {
      if (state.authBusy || state.authMode !== 'signin') return;
      if (state.authStep === 'second' && state.pending && !state.pending.methods.includes(tab.dataset.method)) return;
      state.authMethod = tab.dataset.method;
      hideAuthError();
      applyAuthMethod();
      focusAuthInput();
    });
  }

  ui.authTotp.addEventListener('input', () => {
    ui.authTotp.value = ui.authTotp.value.replace(/[^0-9]/g, '').slice(0, 6);
    hideAuthError();
  });

  ui.unlockForm.addEventListener('submit', handleUnlockSubmit);
  ui.unlockPassword.addEventListener('input', () => {
    ui.unlockError.hidden = true;
  });

  ui.authPassword.addEventListener('input', () => {
    if (state.authMode === 'register') updateRules();
  });

  ui.togglePassword.addEventListener('click', () => {
    const show = ui.authPassword.type === 'password';
    ui.authPassword.type = show ? 'text' : 'password';
    ui.togglePassword.textContent = show ? 'Hide' : 'Show';
    ui.togglePassword.setAttribute('aria-label', show ? 'Hide passphrase' : 'Show passphrase');
    ui.togglePassword.setAttribute('aria-pressed', String(show));
    ui.authPassword.focus();
  });

  ui.authForm.addEventListener('submit', handleAuthSubmit);

  ui.lockBtn.addEventListener('click', () => signOut());
  ui.securityBtn.addEventListener('click', () => {
    if (state.securityPanel) state.securityPanel.open();
  });

  ui.newChatInput.addEventListener('input', () => normalizeHandleInput(ui.newChatInput));
  ui.newChatForm.addEventListener('submit', handleNewChat);

  ui.backBtn.addEventListener('click', closeConversation);
  ui.composer.addEventListener('submit', handleSend);

  ui.messageInput.addEventListener('input', () => {
    autoGrow();
    if (state.active) state.drafts.set(state.active, ui.messageInput.value);
  });

  ui.messageInput.addEventListener('keydown', (event) => {
    if (event.key === 'Enter' && !event.shiftKey && !event.isComposing) {
      event.preventDefault();
      if (!state.sending) ui.composer.requestSubmit();
    }
  });

  ui.verifyBtn.addEventListener('click', openVerifyDialog);
  ui.verifyDialog.addEventListener('click', (event) => {
    if (event.target === ui.verifyDialog) ui.verifyDialog.close();
  });
}

function init() {
  state.securityPanel = initSecurityPanel({ api, showToast });
  bindEvents();
  renderConversations();
  const lastUsername = storageGet('hush:last-username') || '';
  showAuthView(lastUsername);
}

init();
