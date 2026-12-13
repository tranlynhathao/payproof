'use strict';
// PayProof web client. Plain JavaScript, no dependencies. Everything shown
// to the user is set with textContent, never innerHTML. The server decides
// every state change; this page only asks for it.

const $ = (id) => document.getElementById(id);
const vnd = new Intl.NumberFormat('vi-VN');
const state = { token: sessionStorage.getItem('pp.token'), user: null, me: null, transfer: null, challenge: null };

// ---------------------------------------------------------------- API

async function api(method, path, body, extraHeaders = {}) {
  const headers = { ...extraHeaders };
  if (state.token) headers['Authorization'] = 'Bearer ' + state.token;
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  const res = await fetch(path, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) });
  let data = null;
  if (res.status !== 204) {
    try { data = await res.json(); } catch { data = null; }
  }
  if (res.status === 401 && path !== '/api/auth/login') { signOutLocally(); }
  return { status: res.status, data, replayed: res.headers.get('Idempotent-Replayed') === 'true' };
}

function newKey() {
  return crypto.randomUUID();
}

function describeError(r) {
  if (r.data && r.data.error) return r.data.error + ': ' + (r.data.message || '');
  return 'HTTP ' + r.status;
}

// ------------------------------------------------- approval key storage
// The key pair is created with extractable=false, so the private key can be
// used to sign in this browser but its bytes cannot be read by script.

function db() {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open('payproof', 1);
    req.onupgradeneeded = () => req.result.createObjectStore('keys');
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

async function keyGet(username) {
  const d = await db();
  return new Promise((resolve, reject) => {
    const r = d.transaction('keys').objectStore('keys').get(username);
    r.onsuccess = () => resolve(r.result || null);
    r.onerror = () => reject(r.error);
  });
}

async function keyPut(username, value) {
  const d = await db();
  return new Promise((resolve, reject) => {
    const tx = d.transaction('keys', 'readwrite');
    tx.objectStore('keys').put(value, username);
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error);
  });
}

function toBase64(buffer) {
  const bytes = new Uint8Array(buffer);
  let s = '';
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s);
}

// ------------------------------------------------------------- views

function show(view) {
  for (const v of document.querySelectorAll('.view')) v.hidden = v.id !== view;
  for (const b of document.querySelectorAll('.tabs button')) {
    if (b.dataset.view === view) b.setAttribute('aria-current', 'page'); else b.removeAttribute('aria-current');
  }
}

function cell(row, text, cls) {
  const td = document.createElement('td');
  td.textContent = text;
  if (cls) td.className = cls;
  row.appendChild(td);
  return td;
}

function when(iso) {
  return iso ? new Date(iso).toLocaleString() : '';
}

function signOutLocally() {
  state.token = null;
  state.user = null;
  state.me = null;
  state.transfer = null;
  state.challenge = null;
  sessionStorage.removeItem('pp.token');
  // nothing the previous user saw may stay in the page for the next one
  for (const id of ['accounts', 'transfers', 'entries', 'device-list', 'td-fields', 'tf-from']) $(id).replaceChildren();
  for (const id of ['who', 'statement-account', 'td-summary', 'td-payload', 'td-key', 'td-error', 'td-ok',
    'tf-error', 'dv-error', 'dv-list-error', 'device-local']) $(id).textContent = '';
  $('td-approval').hidden = true;
  for (const f of document.querySelectorAll('form')) f.reset();
  $('dv-revoke-password').value = '';
  $('app-view').hidden = true;
  $('login-view').hidden = false;
  $('who').hidden = true;
  $('logout').hidden = true;
}

// A response that arrives after a sign-out or another sign-in is dropped, so
// one user's data is never drawn into another user's page.
function stillSignedInAs(token) {
  return token !== null && state.token === token;
}

async function loadOverview() {
  const token = state.token;
  const me = await api('GET', '/api/me');
  if (!stillSignedInAs(token) || me.status !== 200) return false;
  state.me = me.data;
  $('who').textContent = me.data.displayName + ' (' + me.data.username + ')';
  const list = $('accounts');
  list.replaceChildren();
  const from = $('tf-from');
  from.replaceChildren();
  for (const a of me.data.accounts) {
    const li = document.createElement('li');
    const num = document.createElement('span');
    num.textContent = a.number;
    const bal = document.createElement('strong');
    bal.textContent = vnd.format(a.balance) + ' ' + a.currency;
    li.append(num, bal);
    list.appendChild(li);
    const opt = document.createElement('option');
    opt.value = a.number;
    opt.textContent = a.number + ' · ' + vnd.format(a.balance) + ' ' + a.currency;
    from.appendChild(opt);
  }

  const t = await api('GET', '/api/transfers');
  if (!stillSignedInAs(token)) return false;
  const body = $('transfers');
  body.replaceChildren();
  $('no-transfers').hidden = t.data && t.data.length > 0;
  for (const tr of t.data || []) {
    const row = document.createElement('tr');
    cell(row, when(tr.createdAt));
    cell(row, tr.toName + ' · ' + tr.toAccount);
    cell(row, vnd.format(tr.amount), 'num');
    cell(row, tr.status, 'status status-' + tr.status.toLowerCase());
    const open = document.createElement('button');
    open.type = 'button';
    open.className = 'link';
    open.textContent = 'Open';
    open.addEventListener('click', () => openTransfer(tr.id));
    row.appendChild(document.createElement('td')).appendChild(open);
    body.appendChild(row);
  }

  if (me.data.accounts.length > 0) {
    const number = me.data.accounts[0].number;
    $('statement-account').textContent = number;
    const e = await api('GET', '/api/accounts/' + encodeURIComponent(number) + '/entries');
    if (!stillSignedInAs(token)) return false;
    const eb = $('entries');
    eb.replaceChildren();
    for (const en of e.data || []) {
      const row = document.createElement('tr');
      cell(row, String(en.id));
      cell(row, en.kind);
      cell(row, (en.amount > 0 ? '+' : '') + vnd.format(en.amount), 'num');
      cell(row, vnd.format(en.balanceAfter), 'num');
      cell(row, when(en.at));
      eb.appendChild(row);
    }
  }
  return true;
}

// ----------------------------------------------------------- sign in

$('login-form').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  $('login-error').textContent = '';
  const r = await api('POST', '/api/auth/login', {
    username: $('login-username').value.trim(),
    password: $('login-password').value,
  });
  $('login-password').value = '';
  if (r.status !== 200) { $('login-error').textContent = describeError(r); return; }
  state.token = r.data.token;
  sessionStorage.setItem('pp.token', state.token);
  await enterApp();
});

$('logout').addEventListener('click', async () => {
  let confirmed = false;
  try {
    confirmed = (await api('POST', '/api/auth/logout')).status === 204;
  } catch {
    // network error: the server may still hold the session
  }
  signOutLocally();
  if (!confirmed) {
    $('login-error').textContent = 'Signed out in this browser, but the server did not confirm it. '
      + 'The session ends by itself within 30 minutes.';
  }
});

async function enterApp() {
  const token = state.token;
  $('tf-key').textContent = transferKey;
  show('overview');
  // the app is shown only once the signed-in user's own data has loaded
  let loaded = false;
  try {
    loaded = await loadOverview();
  } catch {
    loaded = false;
  }
  if (state.token !== token) return; // signed out, or someone else signed in, meanwhile
  if (!loaded) {
    // do not keep a token for an account the page could not show
    try { await api('POST', '/api/auth/logout'); } catch { /* best effort */ }
    signOutLocally();
    $('login-error').textContent = 'Could not load your account. Sign in again.';
    return;
  }
  $('login-view').hidden = true;
  $('app-view').hidden = false;
  $('who').hidden = false;
  $('logout').hidden = false;
}

for (const b of document.querySelectorAll('.tabs button')) {
  b.addEventListener('click', async () => {
    show(b.dataset.view);
    if (b.dataset.view === 'overview') await loadOverview();
    if (b.dataset.view === 'devices') await loadDevices();
  });
}

// ------------------------------------------------------- new transfer

let transferKey = newKey();

$('transfer-form').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  $('tf-error').textContent = '';
  const amountText = $('tf-amount').value.trim();
  if (!/^[1-9]\d*$/.test(amountText)) { $('tf-error').textContent = 'Amount must be a whole number of VND'; return; }
  const body = {
    fromAccount: $('tf-from').value,
    toAccount: $('tf-to').value.trim(),
    amount: Number(amountText),
    memo: $('tf-memo').value,
  };
  let r;
  try {
    r = await api('POST', '/api/transfers', body, { 'Idempotency-Key': transferKey });
  } catch {
    $('tf-error').textContent = 'Network error. Submit again: the same Idempotency-Key is reused.';
    return;
  }
  if (r.status === 201) {
    transferKey = newKey();
    $('tf-key').textContent = transferKey;
    $('transfer-form').reset();
    await openTransfer(r.data.id);
    if (r.replayed) $('td-ok').textContent = 'The server replayed the stored result: no second transfer was created.';
  } else {
    $('tf-error').textContent = describeError(r);
    if (r.status !== 400) { transferKey = newKey(); $('tf-key').textContent = transferKey; }
  }
});

// --------------------------------------------------- transfer detail

let approveKey = null;

async function openTransfer(id) {
  $('td-error').textContent = '';
  $('td-ok').textContent = '';
  $('td-approval').hidden = true;
  state.challenge = null;
  const token = state.token;
  const r = await api('GET', '/api/transfers/' + encodeURIComponent(id));
  if (!stillSignedInAs(token)) return;
  if (r.status !== 200) { show('overview'); return; }
  renderTransfer(r.data);
  show('transfer-detail');
}

function renderTransfer(t) {
  state.transfer = t;
  const dl = $('td-fields');
  dl.replaceChildren();
  const rows = [
    ['Status', t.status], ['Amount', vnd.format(t.amount) + ' ' + t.currency], ['From', t.fromAccount],
    ['To', t.toName + ' · ' + t.toAccount], ['Memo', t.memo || '—'], ['Version', String(t.version)],
    ['Created', when(t.createdAt)], ['Expires', when(t.expiresAt)], ['Executed', when(t.executedAt) || '—'],
    ['Failure', t.failureReason || '—'], ['Id', t.id],
  ];
  for (const [k, v] of rows) {
    const dt = document.createElement('dt'); dt.textContent = k;
    const dd = document.createElement('dd'); dd.textContent = v;
    dl.append(dt, dd);
  }
  const pending = t.status === 'PENDING_APPROVAL';
  $('td-challenge').hidden = !pending;
  $('td-cancel').hidden = !pending;
  $('td-edit').hidden = !pending;
  $('td-edit-to').value = t.toAccount;
  $('td-edit-amount').value = String(t.amount);
}

$('td-back').addEventListener('click', async () => { show('overview'); await loadOverview(); });

$('td-cancel').addEventListener('click', async () => {
  const r = await api('POST', '/api/transfers/' + state.transfer.id + '/cancel');
  if (r.status === 200) { renderTransfer(r.data); $('td-approval').hidden = true; } else $('td-error').textContent = describeError(r);
});

$('td-edit').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  $('td-error').textContent = '';
  const body = { toAccount: $('td-edit-to').value.trim(), amount: Number($('td-edit-amount').value.trim()) };
  const r = await api('PATCH', '/api/transfers/' + state.transfer.id, body);
  if (r.status === 200) {
    renderTransfer(r.data);
    if (!$('td-approval').hidden) {
      $('td-ok').textContent = 'Saved as version ' + r.data.version + '. The approval request shown below is now void; signing it will be refused.';
    }
  } else $('td-error').textContent = describeError(r);
});

function parsePayload(text) {
  const fields = {};
  for (const line of text.split('\n').slice(1)) {
    const i = line.indexOf(':');
    fields[line.slice(0, i)] = line.slice(i + 1);
  }
  return fields;
}

$('td-challenge').addEventListener('click', async () => {
  $('td-error').textContent = '';
  $('td-ok').textContent = '';
  // asking for a new challenge voids the one on screen: hide it at once, so
  // the approve button can never act on text that is about to change
  state.challenge = null;
  $('td-approval').hidden = true;
  const transferId = state.transfer.id;
  const r = await api('POST', '/api/transfers/' + transferId + '/challenge');
  if (r.status !== 201) { $('td-error').textContent = describeError(r); return; }
  if (!state.transfer || state.transfer.id !== transferId) return;
  state.challenge = r.data;
  approveKey = newKey();
  // what the user approves is read from the text that gets signed
  const f = parsePayload(r.data.payload);
  $('td-summary').textContent = 'Send ' + vnd.format(Number(f.amount)) + ' ' + f.currency + ' from ' + f.from
    + ' to ' + f.to_name + ' (' + f.to + '). Transfer version ' + f.version + '. Valid until '
    + when(f.expires) + '.';
  $('td-payload').textContent = r.data.payload;
  $('td-key').textContent = approveKey;
  $('td-approval').hidden = false;
});

$('td-approve').addEventListener('click', async () => {
  $('td-error').textContent = '';
  $('td-ok').textContent = '';
  // Capture what is on screen now, before anything asynchronous runs. If the
  // challenge is replaced while this handler waits, it stops instead of
  // signing text the user did not see.
  const challenge = state.challenge;
  const transferId = state.transfer && state.transfer.id;
  const key = approveKey;
  if (!challenge || !transferId) return;
  const replaced = () => state.challenge !== challenge;
  const stored = await keyGet(state.me.username);
  if (!stored) { $('td-error').textContent = 'This browser has no approval key. Register it under "Approval device".'; return; }
  if (replaced()) { $('td-error').textContent = 'The approval request changed. Check it and approve again.'; return; }
  // Sign once per challenge. ECDSA signatures are randomized, so signing again
  // on a retry would change the body and the server would refuse the reused
  // Idempotency-Key; a retry must resend the same request.
  if (!challenge.signature) {
    const sig = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, stored.keyPair.privateKey,
      new TextEncoder().encode(challenge.payload));
    challenge.signature = toBase64(sig);
  }
  if (replaced()) { $('td-error').textContent = 'The approval request changed. Check it and approve again.'; return; }
  let r;
  try {
    r = await api('POST', '/api/transfers/' + transferId + '/approve',
      { challengeId: challenge.challengeId, deviceId: stored.deviceId, signature: challenge.signature },
      { 'Idempotency-Key': key });
  } catch {
    $('td-error').textContent = 'Network error. Press approve again: the same Idempotency-Key is reused.';
    return;
  }
  if (r.status === 200) {
    renderTransfer(r.data);
    $('td-approval').hidden = true;
    $('td-ok').textContent = r.replayed ? 'Already executed: the server replayed the stored result, money moved once.' : 'Executed.';
  } else {
    $('td-error').textContent = describeError(r);
    if (r.data && r.data.transfer) renderTransfer(r.data.transfer);
  }
});

// ----------------------------------------------------------- devices

async function loadDevices() {
  $('dv-list-error').textContent = '';
  const token = state.token;
  const stored = await keyGet(state.me.username);
  const r = await api('GET', '/api/devices');
  if (!stillSignedInAs(token)) return;
  const body = $('device-list');
  body.replaceChildren();
  let localActive = false;
  for (const d of r.data || []) {
    const row = document.createElement('tr');
    const isLocal = stored && stored.deviceId === d.id;
    if (isLocal && !d.revokedAt) localActive = true;
    cell(row, d.label + (isLocal ? ' (this browser)' : ''));
    cell(row, when(d.createdAt));
    cell(row, d.revokedAt ? 'revoked ' + when(d.revokedAt) : 'active');
    const td = document.createElement('td');
    if (!d.revokedAt) {
      const b = document.createElement('button');
      b.type = 'button';
      b.className = 'link';
      b.textContent = 'Revoke';
      b.addEventListener('click', async () => {
        const password = $('dv-revoke-password').value;
        if (!password) { $('dv-list-error').textContent = 'Enter your password above the list to revoke a key.'; return; }
        $('dv-revoke-password').value = '';
        const x = await api('POST', '/api/devices/' + d.id + '/revoke', { password });
        await loadDevices();
        if (x.status !== 204) $('dv-list-error').textContent = describeError(x);
      });
      td.appendChild(b);
    }
    row.appendChild(td);
    body.appendChild(row);
  }
  $('device-local').textContent = localActive
    ? 'This browser holds an active approval key.'
    : 'This browser has no active approval key. Register one to approve transfers.';
}

$('device-form').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  $('dv-error').textContent = '';
  const keyPair = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign', 'verify']);
  const spki = await crypto.subtle.exportKey('spki', keyPair.publicKey);
  const r = await api('POST', '/api/devices', {
    label: $('dv-label').value.trim(),
    publicKey: toBase64(spki),
    password: $('dv-password').value,
  });
  $('dv-password').value = '';
  if (r.status !== 201) { $('dv-error').textContent = describeError(r); return; }
  await keyPut(state.me.username, { deviceId: r.data.id, keyPair });
  await loadDevices();
});

// --------------------------------------------------------------- start

if (state.token) {
  enterApp();
}
