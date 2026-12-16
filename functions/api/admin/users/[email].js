import {json, admins} from '../../../_lib/auth.js';
import {groupEmails, setGroupEmails, revokeSessions} from '../../../_lib/cf.js';

// Removing someone: off the Access list, signed out everywhere, profile deleted.
export async function onRequestDelete({params, env, data}) {
  const email = decodeURIComponent(params.email || '').toLowerCase();
  if (admins(env).includes(email)) return json({error: 'Admins are set in the server settings and cannot be removed here'}, 400);
  try {
    const cur = await groupEmails(env);
    if (cur.includes(email)) await setGroupEmails(env, cur.filter(e => e !== email));
    await revokeSessions(env, email).catch(() => {}); // fails harmlessly if they never signed in
  } catch { return json({error: 'Could not update the Cloudflare access list. Nothing was removed.'}, 502); }
  const now = new Date().toISOString();
  await env.DB.batch([
    env.DB.prepare('DELETE FROM users WHERE email = ?').bind(email),
    env.DB.prepare('INSERT INTO audit (ts, actor, action, target) VALUES (?, ?, ?, ?)').bind(now, data.user.email, 'remove', email)]);
  return json({ok: true});
}
