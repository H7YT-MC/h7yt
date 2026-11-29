import { createSessionToken, cookieHeader, json, verifyPassword } from '../../_lib/auth.js';

export async function onRequestPost({ env, request }) {
  const { email, password } = await request.json();
  const user = await env.DB.prepare(
    `SELECT id, password_hash FROM users WHERE email = ? AND provider = 'local'`
  ).bind((email || '').toLowerCase()).first();

  if (!user || !(await verifyPassword(password || '', user.password_hash))) {
    return json({ error: 'メールアドレスまたはパスワードが違います' }, 401);
  }

  const token = await createSessionToken(env, user.id);
  return json({ ok: true }, 200, [cookieHeader('session', token, 2592000)]);
}
