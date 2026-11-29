import { getSessionUserId, json } from '../../_lib/auth.js';

export async function onRequestGet({ env, request }) {
  const userId = await getSessionUserId(env, request);
  if (!userId) return json({ user: null });

  const user = await env.DB.prepare('SELECT id, name FROM users WHERE id = ?')
    .bind(userId).first();
  return json({ user: user ?? null });
}
