// Cloudflare API calls. The token needs only "Access: Organizations, Identity Providers, and Groups: Edit" on this account.
async function cf(env, method, path, body) {
  const r = await fetch(`https://api.cloudflare.com/client/v4/accounts/${env.CF_ACCOUNT_ID}${path}`, {
    method, headers: {Authorization: `Bearer ${env.CF_API_TOKEN}`, 'Content-Type': 'application/json'}, body: body ? JSON.stringify(body) : undefined});
  const j = await r.json().catch(() => ({}));
  if (!r.ok || j.success === false) throw new Error(`Cloudflare API ${method} ${path.split('/').slice(0, 3).join('/')} failed: ${r.status}`);
  return j.result;
}
const groupPath = env => `/access/groups/${env.ACCESS_GROUP_ID}`;

export async function groupEmails(env) {
  const g = await cf(env, 'GET', groupPath(env));
  return (g.include || []).map(r => r.email?.email?.toLowerCase()).filter(Boolean);
}
export async function setGroupEmails(env, emails) {
  const g = await cf(env, 'GET', groupPath(env));
  const other = (g.include || []).filter(r => !r.email);         // keep any non-email rules untouched
  const include = [...other, ...[...new Set(emails)].sort().map(email => ({email: {email}}))];
  if (!include.length) include.push({email: {email: 'nobody@invalid.invalid'}}); // a group can't be empty
  await cf(env, 'PUT', groupPath(env), {name: g.name, include, exclude: g.exclude || [], require: g.require || []});
}
export const revokeSessions = (env, email) => cf(env, 'POST', '/access/organizations/revoke_user', {email});
