import {json} from '../_lib/auth.js';
import {profileErrors} from '../_lib/validate.js';

export const onRequestGet = ({data}) => json(data.user);

export async function onRequestPut({request, env, data}) {
  const body = await request.json().catch(() => null);
  if (!body || Object.keys(body).some(k => !['name', 'username'].includes(k))) return json({error: 'Only name and username can be saved'}, 400);
  const {e, name, username} = profileErrors(body);
  if (Object.keys(e).length) return json({error: 'Check the highlighted fields', fields: e}, 400);
  const now = new Date().toISOString(), {email} = data.user;
  const taken = await env.DB.prepare('SELECT 1 FROM users WHERE username = ? AND email <> ?').bind(username, email).first();
  if (taken) return json({error: 'That username is taken', fields: {username: 'That username is taken.'}}, 409);
  await env.DB.batch([
    env.DB.prepare(`INSERT INTO users (email, name, username, invited_by, invited_at, joined_at, updated_at) VALUES (?1, ?2, ?3, ?1, ?4, ?4, ?4)
      ON CONFLICT(email) DO UPDATE SET name = ?2, username = ?3, joined_at = COALESCE(joined_at, ?4), updated_at = ?4`).bind(email, name, username, now),
    env.DB.prepare('INSERT INTO audit (ts, actor, action, target) VALUES (?, ?, ?, ?)').bind(now, email, 'profile', email)]);
  return json({...data.user, profile: {name, username}});
}
