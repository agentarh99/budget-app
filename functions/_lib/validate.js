// Only a display name and a username are accepted. Digits are not allowed in names, so a sort code,
// account or card number can't be typed in as a "name"; usernames allow at most 4 digits.
export const EMAIL = /^[a-z0-9._%+-]{1,64}@[a-z0-9-]+(\.[a-z0-9-]+)+$/;
export function profileErrors(p) {
  const e = {}, name = String(p?.name ?? '').trim().replace(/\s+/g, ' '), username = String(p?.username ?? '').trim().toLowerCase();
  if (!/^[\p{L}][\p{L}' .-]{0,58}[\p{L}.]$/u.test(name)) e.name = 'Use 2 to 60 letters. Spaces, hyphens and apostrophes are fine. No numbers.';
  if (!/^[a-z][a-z0-9_.]{2,23}$/.test(username)) e.username = 'Use 3 to 24 characters: letters, numbers, dots or underscores, starting with a letter.';
  else if ((username.match(/\d/g) || []).length > 4) e.username = 'Use no more than 4 numbers.';
  return {e, name, username};
}
