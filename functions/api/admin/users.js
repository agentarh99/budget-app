import {json, admins} from '../../_lib/auth.js';
import {EMAIL} from '../../_lib/validate.js';
import {groupEmails, setGroupEmails} from '../../_lib/cf.js';

export async function onRequestGet({env}) {
  const {results} = await env.DB.prepare('SELECT email, name, username, invited_at, joined_at FROM users ORDER BY invited_at').all();
  let access = null;
  try { access = await groupEmails(env); } catch { /* shown as unknown */ }
  const rows = results.map(r => ({...r, admin: admins(env).includes(r.email), access: access ? access.includes(r.email) || admins(env).includes(r.email) : null}));
  return json({users: rows, accessOk: access !== null});
}

export async function onRequestPost({request, env, data}) {
  const body = await request.json().catch(() => null), email = String(body?.email || '').trim().toLowerCase();
  if (!EMAIL.test(email) || email.length > 254) return json({error: 'Enter a valid email address'}, 400);
  const now = new Date().toISOString();
  const exists = await env.DB.prepare('SELECT 1 FROM users WHERE email = ?').bind(email).first();
  if (!exists) await env.DB.prepare('INSERT INTO users (email, invited_by, invited_at) VALUES (?, ?, ?)').bind(email, data.user.email, now).run();
  try { const cur = await groupEmails(env); if (!cur.includes(email)) await setGroupEmails(env, [...cur, email]); }
  catch (err) {
    if (!exists) await env.DB.prepare('DELETE FROM users WHERE email = ? AND joined_at IS NULL').bind(email).run();
    return json({error: 'Could not update the Cloudflare access list. Nobody was invited.'}, 502);
  }
  await env.DB.prepare('INSERT INTO audit (ts, actor, action, target) VALUES (?, ?, ?, ?)').bind(now, data.user.email, 'invite', email).run();
  return json({ok: true, email, already: !!exists}, exists ? 200 : 201);
}
