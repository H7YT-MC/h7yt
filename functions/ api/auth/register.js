import { createSessionToken, cookieHeader, hashPassword, json } from '../../_lib/auth.js';

export async function onRequestPost({ env, request }) {
  const { email, password, name } = await request.json();
  if (!email || !password || password.length < 8) {
    return json({ error: 'メールアドレスと8文字以上のパスワードを入力してください' }, 400);
  }

  const id = crypto.randomUUID();
  const hash = await hashPassword(password);
  try {
    await env.DB.prepare(
      `INSERT INTO users (id, email, name, password_hash, provider, created_at)
       VALUES (?, ?, ?, ?, 'local', ?)`
    ).bind(id, email.toLowerCase(), name || 'ユーザー', hash, Date.now()).run();
  } catch (e) {
    return json({ error: 'このメールアドレスは登録済みです' }, 409);
  }

  const token = await createSessionToken(env, id);
  return json({ ok: true }, 200, [cookieHeader('session', token, 2592000)]);
}
