import { checkState, finishOAuthLogin } from '../../../_lib/auth.js';

export async function onRequestGet({ env, request }) {
  const url = new URL(request.url);
  const code = url.searchParams.get('code');
  if (!code || !checkState(request, url)) {
    return new Response('認証に失敗しました', { status: 400 });
  }

  const tokenRes = await fetch('https://oauth2.googleapis.com/token', {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      client_id: env.GOOGLE_CLIENT_ID,
      client_secret: env.GOOGLE_CLIENT_SECRET,
      grant_type: 'authorization_code',
      code,
      redirect_uri: `${url.origin}/api/auth/google/callback`,
    }),
  });
  if (!tokenRes.ok) return new Response('トークン取得に失敗しました', { status: 502 });
  const { access_token } = await tokenRes.json();

  const userRes = await fetch('https://openidconnect.googleapis.com/v1/userinfo', {
    headers: { Authorization: `Bearer ${access_token}` },
  });
  const user = await userRes.json();

  return finishOAuthLogin(env, request, {
    provider: 'google',
    providerId: user.sub,
    name: user.name || user.email,
    email: user.email,
  });
}
