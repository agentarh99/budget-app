import {verifyAccess, admins, json} from '../_lib/auth.js';

// Every /api request: verified Access identity, same-origin, JSON only. Then the user must be on the list.
export async function onRequest(ctx) {
  const {request, env} = ctx, url = new URL(request.url);
  if (request.method !== 'GET') {
    const origin = request.headers.get('Origin');
    if (origin !== url.origin) return json({error: 'Bad origin'}, 403);
    if (!(request.headers.get('Content-Type') || '').startsWith('application/json') && request.method !== 'DELETE') return json({error: 'JSON only'}, 415);
  }
  let email;
  try { email = await verifyAccess(request, env); } catch { return json({error: 'Sign-in check unavailable'}, 503); }
  if (!email) return json({error: 'Not signed in'}, 401);
  const isAdmin = admins(env).includes(email);
  const row = await env.DB.prepare('SELECT email, name, username FROM users WHERE email = ?').bind(email).first();
  if (!row && !isAdmin) return json({error: 'No longer invited'}, 403); // removed users lose API access at once
  if (url.pathname.startsWith('/api/admin/') && !isAdmin) return json({error: 'Admins only'}, 403);
  ctx.data.user = {email, isAdmin, profile: row ? {name: row.name, username: row.username} : null};
  const res = await ctx.next();
  res.headers.set('Cache-Control', 'no-store');
  return res;
}
