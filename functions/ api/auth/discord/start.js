import { cookieHeader, redirect } from '../../../_lib/auth.js';

export async function onRequestGet({ env, request }) {
  const state = crypto.randomUUID();
  const origin = new URL(request.url).origin;
  const params = new URLSearchParams({
    client_id: env.DISCORD_CLIENT_ID,
    redirect_uri: `${origin}/api/auth/discord/callback`,
    response_type: 'code',
    scope: 'identify',
    state,
  });
  return redirect(`https://discord.com/oauth2/authorize?${params}`, [
    cookieHeader('oauth_state', state, 600),
  ]);
}
