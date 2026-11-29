
const enc = new TextEncoder();
const MAX_AGE = 2592000; // 30日

export function b64url(buf) {
  let s = '';
  for (const b of new Uint8Array(buf)) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function fromB64url(str) {
  let s = str.replace(/-/g, '+').replace(/_/g, '/');
  while (s.length % 4) s += '=';
  return Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
}

export function getCookie(request, name) {
  const cookies = request.headers.get('Cookie') || '';
  for (const part of cookies.split(';')) {
    const [k, ...v] = part.trim().split('=');
    if (k === name) return v.join('=');
  }
  return null;
}

export function cookieHeader(name, value, maxAge) {
  return `${name}=${value}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${maxAge}`;
}

export function redirect(location, cookies = []) {
  const headers = new Headers({ Location: location });
  for (const c of cookies) headers.append('Set-Cookie', c);
  return new Response(null, { status: 302, headers });
}

export function json(data, status = 200, cookies = []) {
  const headers = new Headers({ 'Content-Type': 'application/json' });
  for (const c of cookies) headers.append('Set-Cookie', c);
  return new Response(JSON.stringify(data), { status, headers });
}

// ---- セッション（HMAC署名付きトークン） ----

function hmacKey(env) {
  return crypto.subtle.importKey(
    'raw', enc.encode(env.SESSION_SECRET),
    { name: 'HMAC', hash: 'SHA-256' }, false, ['sign', 'verify']
  );
}

export async function createSessionToken(env, userId) {
  const body = b64url(enc.encode(JSON.stringify({ uid: userId, exp: Date.now() + MAX_AGE * 1000 })));
  const sig = await crypto.subtle.sign('HMAC', await hmacKey(env), enc.encode(body));
  return `${body}.${b64url(sig)}`;
}

export async function getSessionUserId(env, request) {
  const token = getCookie(request, 'session');
  if (!token) return null;
  const [body, sig] = token.split('.');
  if (!body || !sig) return null;
  const ok = await crypto.subtle.verify(
    'HMAC', await hmacKey(env), fromB64url(sig), enc.encode(body)
  );
  if (!ok) return null;
  const payload = JSON.parse(new TextDecoder().decode(fromB64url(body)));
  return payload.exp > Date.now() ? payload.uid : null;
}

// ---- パスワード（PBKDF2） ----

async function derive(password, salt) {
  const key = await crypto.subtle.importKey(
    'raw', enc.encode(password), 'PBKDF2', false, ['deriveBits']
  );
  return crypto.subtle.deriveBits(
    { name: 'PBKDF2', salt, iterations: 100000, hash: 'SHA-256' }, key, 256
  );
}

export async function hashPassword(password) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const bits = await derive(password, salt);
  return `${b64url(salt)}.${b64url(bits)}`;
}

export async function verifyPassword(password, stored) {
  const [saltB64, hashB64] = stored.split('.');
  const bits = await derive(password, fromB64url(saltB64));
  return b64url(bits) === hashB64;
}

// ---- OAuth共通 ----

export function checkState(request, url) {
  const state = url.searchParams.get('state');
  return !!state && state === getCookie(request, 'oauth_state');
}

export async function finishOAuthLogin(env, request, { provider, providerId, name, email }) {
  const userId = `${provider}:${providerId}`;
  await env.DB.prepare(
    `INSERT OR IGNORE INTO users (id, email, name, provider, created_at)
     VALUES (?, ?, ?, ?, ?)`
  ).bind(userId, email ?? null, name, provider, Date.now()).run();

  const token = await createSessionToken(env, userId);
  return redirect('/', [
    cookieHeader('session', token, MAX_AGE),
    cookieHeader('oauth_state', '', 0),
  ]);
}
