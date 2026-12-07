/* Statement PDF parsers for Barclays current account and American Express statements.
 *
 * Runs entirely on the device. Input is the positioned text that the bundled PDF reader (pdf.js) extracts.
 * Output is only: date, description, amount (positive = money out), plus totals used to check the parse.
 * Account numbers, sort codes, card numbers and references are stripped by cleanDescription() in app.js
 * before anything is saved, and any line that still looks sensitive is refused.
 */
'use strict';

const MONTHS = {jan: 0, feb: 1, mar: 2, apr: 3, may: 4, jun: 5, jul: 6, aug: 7, sep: 8, oct: 9, nov: 10, dec: 11,
  january: 0, february: 1, march: 2, april: 3, june: 5, july: 6, august: 7, september: 8, october: 9, november: 10, december: 11};
const MONTH_SHORT = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
const AMOUNT_RE = /^-?£?\d{1,3}(,\d{3})*\.\d{2}$/;
const parseAmount = s => Number(String(s).replace(/[£,]/g, ''));
const iso = (y, m, d) => `${y}-${String(m + 1).padStart(2, '0')}-${String(d).padStart(2, '0')}`;

// Groups pdf.js text items into lines (by y position), each a list of {x, r (right edge), s}.
function toLines(pages) {
  const out = [];
  pages.forEach((items, p) => {
    const its = items.filter(i => i.str && i.str.trim()).map(i => ({x: i.transform[4], y: i.transform[5], r: i.transform[4] + i.width, s: i.str.trim()}));
    its.sort((a, b) => b.y - a.y || a.x - b.x);
    let cur = null;
    for (const it of its) {
      if (cur && Math.abs(cur.y - it.y) <= 2.5) cur.items.push(it);
      else { cur = {page: p, y: it.y, items: [it]}; out.push(cur); }
    }
    out.filter(l => l.page === p).forEach(l => { l.items.sort((a, b) => a.x - b.x); l.text = l.items.map(i => i.s).join(' '); });
  });
  return out;
}
// Year for a transaction month, given the statement's end date (statements can span a year end).
function yearFor(month, end) { return month > end.m ? end.y - 1 : end.y; }

function detectStatement(lines) {
  const all = lines.map(l => l.text).join('\n');
  if (/American Express/i.test(all) && /Transaction Details/i.test(all)) return 'Amex';
  if (/Barclays/i.test(all) && /Money out/i.test(all) && /Money in/i.test(all)) return 'Barclays';
  return null;
}

function parseBarclays(lines) {
  const all = lines.map(l => l.text).join('\n');
  const m = all.match(/Statement date (\d{1,2}) ([A-Za-z]{3,9}) (\d{4})/) || all.match(/- (\d{1,2}) ([A-Za-z]{3,9}) (\d{4})/);
  if (!m) throw new Error('Could not find the statement date.');
  const end = {d: +m[1], m: MONTHS[m[2].toLowerCase()], y: +m[3]};
  const tx = []; let cols = null, date = null, last = null, start = null, endBal = null, inTable = false;
  for (const l of lines) {
    const hdr = l.items.find(i => i.s === 'Money out'), mi = l.items.find(i => i.s === 'Money in'), bal = l.items.find(i => i.s === 'Balance');
    if (hdr && mi && bal) {
      cols = {out: hdr.r, in: mi.r, bal: bal.r, max: bal.r + 15};
      inTable = true; last = null; continue;
    }
    if (!inTable || !cols) continue;
    if (/^(Continued|Barclays Bank UK PLC)/.test(l.text) || /Anything Wrong\?/.test(l.text)) { inTable = false; continue; }
    const items = l.items.filter(i => i.x < cols.max);
    if (!items.length) continue;
    let rest = items;
    const dm = items[0].s.match(/^(\d{1,2}) ([A-Za-z]{3})$/);
    if (dm && items[0].x < 100) { const mo = MONTHS[dm[2].toLowerCase()]; date = iso(yearFor(mo, end), mo, +dm[1]); rest = items.slice(1); }
    const words = rest.filter(i => !AMOUNT_RE.test(i.s)).map(i => i.s).join(' ');
    const nums = rest.filter(i => AMOUNT_RE.test(i.s));
    const near = (n, c) => c !== undefined && Math.abs(n.r - c) < 12;
    if (/^Start balance/i.test(words)) { const b = nums.find(n => near(n, cols.bal)); if (b) start = parseAmount(b.s); continue; }
    if (/^End balance/i.test(words)) { const b = nums.find(n => near(n, cols.bal)); if (b) endBal = parseAmount(b.s); inTable = false; continue; }
    const out = nums.find(n => near(n, cols.out)), inn = nums.find(n => near(n, cols.in));
    if (out || inn) {
      last = {date, lines: [words], amount: out ? parseAmount(out.s) : -parseAmount(inn.s)};
      tx.push(last);
    } else if (last && words) last.lines.push(words);
  }
  const moneyOut = tx.filter(t => t.amount > 0).reduce((a, t) => a + t.amount, 0);
  const moneyIn = -tx.filter(t => t.amount < 0).reduce((a, t) => a + t.amount, 0);
  const stated = {in: all.match(/Money in\s+£([\d,]+\.\d{2})/), out: all.match(/Money out\s+£([\d,]+\.\d{2})/)};
  const checks = [];
  if (stated.in && stated.out) checks.push({label: 'Money in and out match the statement totals',
    ok: Math.abs(moneyIn - parseAmount(stated.in[1])) < 0.005 && Math.abs(moneyOut - parseAmount(stated.out[1])) < 0.005});
  if (start !== null && endBal !== null) checks.push({label: 'Start balance plus money in, less money out, equals the end balance',
    ok: Math.abs(start + moneyIn - moneyOut - endBal) < 0.005});
  return {account: 'Barclays', period: MONTH_SHORT[end.m], endDate: iso(end.y, end.m, end.d), endBalance: endBal,
    tx: tx.map(t => ({date: t.date, raw: t.lines.join(' | '), amount: Math.round(t.amount * 100) / 100})), checks, moneyIn, moneyOut};
}

function parseAmex(lines) {
  const all = lines.map(l => l.text).join('\n');
  const m = all.match(/to (\d{1,2}) ([A-Za-z]+) (\d{4})/) || all.match(/payments and charges received by (\d{1,2}) ([A-Za-z]+) (\d{4})/);
  if (!m) throw new Error('Could not find the statement period.');
  const end = {d: +m[1], m: MONTHS[m[2].toLowerCase()], y: +m[3]};
  const holder = (all.match(/Prepared for[^\n]*\n([A-Z][A-Z .'-]+?)\s{0,}(xxxx|$)/m) || [])[1]?.trim();
  const tx = []; let amtCol = null, last = null, section = [];
  for (const l of lines) {
    const hdr = l.items.find(i => /^Amount £$/.test(i.s));
    if (hdr) { amtCol = hdr.r; last = null; continue; }
    if (!amtCol) continue;
    const tot = l.text.match(/^Total new spend transactions for (.+?)\s+[\d,]+\.\d{2}$/);
    if (tot) {
      const name = tot[1].trim();
      const norm = x => x.replace(/^(MR|MRS|MS|MISS|DR)\s+/, '').trim();
      if (holder && norm(name) !== norm(holder)) section.forEach(t => t.supp = true);
      section = []; last = null; continue;
    }
    if (/^Statement of Account/.test(l.text)) { amtCol = null; last = null; continue; }
    if (l.items.length === 1 && l.items[0].s === 'CR' && last) { last.amount = -Math.abs(last.amount); continue; }
    const d = l.text.match(/^([A-Z][a-z]{2}) (\d{1,2}) ([A-Z][a-z]{2}) (\d{1,2}) /);
    const amt = l.items.find(i => AMOUNT_RE.test(i.s) && Math.abs(i.r - amtCol) < 12);
    if (d && amt && MONTHS[d[1].toLowerCase()] !== undefined) {
      const mo = MONTHS[d[1].toLowerCase()];
      const details = l.items.filter(i => i.x > 90 && i.r < amtCol - 60 && !/^\d+,\d{2}$/.test(i.s)).map(i => i.s).join(' ');
      last = {date: iso(yearFor(mo, end), mo, +d[2]), lines: [details], amount: parseAmount(amt.s)};
      tx.push(last); section.push(last);
    } else if (last && !/EURO|DOLLAR|Exchange Rate|Nonsterling|^[A-Z ]+ (POUND|FRANC|KRONA|KRONE|YEN)$/i.test(l.text) && l.items.every(i => i.r < amtCol - 60) && l.items[0].x > 90) {
      last.lines.push(l.text);
    }
  }
  const credits = -tx.filter(t => t.amount < 0).reduce((a, t) => a + t.amount, 0);
  const debits = tx.filter(t => t.amount > 0).reduce((a, t) => a + t.amount, 0);
  const sm = all.match(/£\s?([\d,]+\.\d{2})\s*-\s*£\s?([\d,]+\.\d{2})\s*\+\s*£\s?([\d,]+\.\d{2})\s*=\s*£\s?([\d,]+\.\d{2})/);
  const checks = [];
  let endBalance = null;
  if (sm) {
    endBalance = parseAmount(sm[4]);
    checks.push({label: 'Credits and debits match the statement summary',
      ok: Math.abs(credits - parseAmount(sm[2])) < 0.005 && Math.abs(debits - parseAmount(sm[3])) < 0.005});
  }
  return {account: 'Amex', period: MONTH_SHORT[end.m], endDate: iso(end.y, end.m, end.d), endBalance,
    tx: tx.map(t => ({date: t.date, raw: t.lines.join(' | ') + (t.supp ? ' (supplementary card)' : ''), amount: Math.round(t.amount * 100) / 100})),
    checks, moneyIn: credits, moneyOut: debits};
}

function parseStatement(pages) {
  const lines = toLines(pages);
  const kind = detectStatement(lines);
  if (kind === 'Barclays') return parseBarclays(lines);
  if (kind === 'Amex') return parseAmex(lines);
  throw new Error('This does not look like a Barclays or American Express statement.');
}

// Turns raw statement text into a readable merchant name. Runs before the bank-detail stripper.
function tidyMerchant(raw, account) {
  let s = raw;
  if (account === 'Amex') {
    s = s.split(' | ')[0];
    s = s.replace(/^(3CPAYMENT\*|CKO\*|SQ \*|SUMUP \*|IZ \*|ZTL\*)/i, '').replace(/\s{2,}.*$/, m => m.length > 25 ? '' : m);
    s = s.replace(/\b(PAYPAL) \*/i, 'PayPal ').replace(/\s+/g, ' ').trim();
    if (/\(supplementary card\)$/.test(raw) && !/supplementary/.test(s)) s += ' (supplementary card)';
  }
  return s;
}

if (typeof module !== 'undefined') module.exports = {parseStatement, toLines, tidyMerchant};
