import { cookieHeader, redirect } from '../../../_lib/auth.js';

export async function onRequestGet({ env, request }) {
  const state = crypto.randomUUID();
  const origin = new URL(request.url).origin;
  const params = new URLSearchParams({
    client_id: env.GOOGLE_CLIENT_ID,
    redirect_uri: `${origin}/api/auth/google/callback`,
    response_type: 'code',
    scope: 'openid email profile',
    prompt: 'select_account',
    state,
  });
  return redirect(`https://accounts.google.com/o/oauth2/v2/auth?${params}`, [
    cookieHeader('oauth_state', state, 600),
  ]);
}
