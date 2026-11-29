import { checkState, finishOAuthLogin } from '../../../_lib/auth.js';

export async function onRequestGet({ env, request }) {
  const url = new URL(request.url);
  const code = url.searchParams.get('code');
  if (!code || !checkState(request, url)) {
    return new Response('認証に失敗しました', { status: 400 });
  }

  const tokenRes = await fetch('https://discord.com/api/oauth2/token', {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      client_id: env.DISCORD_CLIENT_ID,
      client_secret: env.DISCORD_CLIENT_SECRET,
      grant_type: 'authorization_code',
      code,
      redirect_uri: `${url.origin}/api/auth/discord/callback`,
    }),
  });
  if (!tokenRes.ok) return new Response('トークン取得に失敗しました', { status: 502 });
  const { access_token } = await tokenRes.json();

  const userRes = await fetch('https://discord.com/api/users/@me', {
    headers: { Authorization: `Bearer ${access_token}` },
  });
  const user = await userRes.json();

  return finishOAuthLogin(env, request, {
    provider: 'discord',
    providerId: user.id,
    name: user.global_name || user.username,
    email: null,
  });
}
