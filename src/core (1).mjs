// MediRoster server logic: accounts, permissions, roster, attendance, email.
// Storage layout (Netlify Blobs), built so many people can use it at once without overwriting each other:
//   cfg                      departments, shift templates, hospital zone      (Master only writes)
//   staff                    list of all staff (no passcodes)                 (Master only writes)
//   acct/<id>                passcode hash, temp passcode, flags, lockout     (one per person)
//   pend/<id>                one marker per pending passcode-reset request
//   onb/<id>                 one marker per queued welcome email (bulk import)
//   roster/<monday>/<0-f>    shifts for one week, split into 16 parts
//   att/<date>/<id>/<hhmm>/<metres>   one record per clock-in (details live in the key name)
//   attp/<id>/<date>/<hhmm>/<metres>  same, for each person's own history
//   sent/<date>              which reminder emails were already sent
//   logs, maillog            activity logs (newest first, capped)
import { smtpSend } from './smtp.mjs';
import { pushUsers, vapidKeys } from './push.mjs';

export const MASTER_ID = 'EMP-2026-M01';
class HttpError extends Error { constructor(status, message) { super(message); this.status = status; } }
const fail = (status, message) => { throw new HttpError(status, message); };

/* ---------- passwords and session tokens (Web Crypto, works on Cloudflare Workers) ---------- */
const enc = new TextEncoder();
const hex = (buf) => [...new Uint8Array(buf)].map((x) => x.toString(16).padStart(2, '0')).join('');
const unhex = (h) => Uint8Array.from(String(h).match(/../g) || [], (x) => parseInt(x, 16));
const rhex = (n) => hex(crypto.getRandomValues(new Uint8Array(n)));
const rint = (min, max) => { const range = max - min, limit = Math.floor(4294967296 / range) * range; let x; do { x = crypto.getRandomValues(new Uint32Array(1))[0]; } while (x >= limit); return min + (x % range); };
const ctEq = (a, b) => { a = String(a); b = String(b); if (a.length !== b.length) return false; let d = 0; for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i); return d === 0; };
const b64u = (str) => btoa(str).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const unb64u = (t) => { t = String(t).replace(/-/g, '+').replace(/_/g, '/'); while (t.length % 4) t += '='; return atob(t); };
const hmacHex = async (keyStr, data) => hex(await crypto.subtle.sign('HMAC', await crypto.subtle.importKey('raw', enc.encode(keyStr), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']), enc.encode(data)));
const sha = async (v) => hex(await crypto.subtle.digest('SHA-256', enc.encode(String(v))));
const safeEq = async (a, b) => ctEq(await sha(a), await sha(b));
let PEPPER = '';
const PBKDF2_ITER = 20000; // moderate on purpose: keeps a login well inside Cloudflare's free CPU limit; a server-side pepper adds protection
async function kdf(p, saltHex) {
  const k = await crypto.subtle.importKey('raw', enc.encode(String(p)), 'PBKDF2', false, ['deriveBits']);
  return hmacHex(PEPPER, hex(await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: unhex(saltHex), iterations: PBKDF2_ITER }, k, 256)));
}
const hashPass = async (p) => { const salt = rhex(16); return salt + ':' + (await kdf(p, salt)); };
const verifyPass = async (p, h) => { try { const [salt, x] = String(h).split(':'); return ctEq(await kdf(p, salt), x); } catch (e) { return false; } };
const strong = (x) => typeof x === 'string' && x.length >= 8 && x.length <= 64 && /[A-Za-z]/.test(x) && /\d/.test(x);
function tempPass() {
  const L = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz', D = '23456789', A = L + D;
  const c = [L[rint(0, L.length)], D[rint(0, D.length)]];
  while (c.length < 8) c.push(A[rint(0, A.length)]);
  for (let i = 7; i > 0; i--) { const j = rint(0, i + 1); [c[i], c[j]] = [c[j], c[i]]; }
  return c.join('');
}
const SESSION_DAYS = 30; // stay signed in for 30 days; the session is renewed automatically while the app is used
const goodUrl = (u) => { const t = String(u || '').trim().replace(/\/+$/, ''); return /^https?:\/\/[^\s]+$/.test(t) ? t : ''; };
const zoneOf = (env) => { const z = String(env.TIMEZONE || '').trim(); try { new Intl.DateTimeFormat('en-GB', { timeZone: z }); return z; } catch (e) { return 'Asia/Kolkata'; } };
const sessKey = (env) => 'mediroster|' + (env.SESSION_SECRET || '') + '|' + (env.MASTER_PASSCODE || '');
const sign = async (env, uid) => { const p = uid + '|' + (Date.now() + SESSION_DAYS * 864e5); return b64u(p) + '.' + (await hmacHex(sessKey(env), p)); };
async function unsign(env, tk) {
  try {
    const [b, mac] = String(tk).split('.'), p = unb64u(b);
    if (!ctEq(mac, await hmacHex(sessKey(env), p))) return null;
    const [uid, exp] = p.split('|'); return Number(exp) > Date.now() ? { uid, exp: Number(exp) } : null;
  } catch (e) { return null; }
}

/* ---------- email: Gmail (no domain needed) or Resend (needs a verified domain) ---------- */
export async function sendMail(env, to, subject, text, attachments) {
  if (env.GMAIL_USER && env.GMAIL_APP_PASSWORD) {
    try {
      await smtpSend({ host: 'smtp.gmail.com', port: 465, user: env.GMAIL_USER, pass: String(env.GMAIL_APP_PASSWORD).replace(/\s+/g, ''), fromName: env.EMAIL_FROM_NAME || 'MediRoster', to, subject, text, attachments });
      return { ok: true, status: 200 };
    } catch (e) { return { ok: false, status: String(e.code || e.message).slice(0, 80) }; }
  }
  if (!env.RESEND_API_KEY) return { ok: false, status: 'no email service configured' };
  try {
    const r = await fetch('https://api.resend.com/emails', {
      method: 'POST',
      headers: { Authorization: 'Bearer ' + env.RESEND_API_KEY, 'Content-Type': 'application/json' },
      body: JSON.stringify({ from: env.EMAIL_FROM || 'MediRoster <onboarding@resend.dev>', to: [to], subject, text, ...(attachments && attachments.length ? { attachments: attachments.map((f) => ({ filename: f.name, content: btoa(unescape(encodeURIComponent(f.data))) })) } : {}) }),
    });
    return { ok: r.ok, status: r.status };
  } catch (e) { return { ok: false, status: e.message }; }
}
const onboardText = (site, id, pw) => `Welcome to MediRoster. Your official hospital staff account has been provisioned. Please click this link to set up your profile: ${site}. Use your temporary credentials to log in: Staff ID: ${id}, Temporary Passcode: ${pw}.\n\nTo copy your credentials, press and hold a line below, then choose Copy:\n\nStaff ID:\n${id}\n\nTemporary Passcode:\n${pw}` + (site ? `\n\nQuick sign-in (fills in both for you): ${site}/#u=${id}&p=${pw}` : '');
const SOON_TEXT = 'Reminder: Your shift is about to start in about 30 minutes. Please get ready and make sure you are logged into your dashboard so you can clock in via the designated hospital geofence.';
const START_TEXT = 'Your shift has started. Please ensure you are logged into your dashboard and have clocked in via the designated hospital geofence.';

/* ---------- small helpers ---------- */
const asList = (v) => (Array.isArray(v) ? v : v ? [v] : []);
const clean = (x, max) => String(x == null ? '' : x).trim().slice(0, max);
const ymd = (ms) => new Date(ms).toISOString().slice(0, 10);
const validDate = (d) => /^\d{4}-\d{2}-\d{2}$/.test(d) && !isNaN(Date.parse(d + 'T00:00:00Z'));
const mondayOf = (d) => { const t = Date.parse(d + 'T00:00:00Z'); return ymd(t - ((new Date(t).getUTCDay() + 6) % 7) * 864e5); };
const shardOf = (id) => { let h = 0; for (const c of String(id)) h = (h * 31 + c.charCodeAt(0)) >>> 0; return (h % 16).toString(16); };
const SHARDS = '0123456789abcdef'.split('');
function wall(date, tz) {
  const f = new Intl.DateTimeFormat('en-CA', { timeZone: tz, year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', hourCycle: 'h23' });
  const o = {}; f.formatToParts(date).forEach((p) => { o[p.type] = p.value; });
  return { y: +o.year, m: +o.month, d: +o.day, h: +o.hour, mi: +o.minute };
}
const todayIn = (tz, at = new Date()) => { const w = wall(at, tz); return ymd(Date.UTC(w.y, w.m - 1, w.d)); };
const stamp = (tz, at = new Date()) => at.toLocaleString('en-GB', { timeZone: tz });
function dist(a, b, c, d) {
  const R = 6371e3, r = (x) => (x * Math.PI) / 180, p = r(c - a), q = r(d - b);
  const h = Math.sin(p / 2) ** 2 + Math.cos(r(a)) * Math.cos(r(c)) * Math.sin(q / 2) ** 2;
  return 2 * R * Math.asin(Math.sqrt(h));
}
const tsOfKey = (k) => Number(String(k).split('/').pop().split('-')[0]);
const dmRoom = (a, b) => 'dm_' + [a, b].sort().join('_');
const chatKey = (room, ts) => `chat/${room}/${ymd(ts)}/${String(ts).padStart(13, '0')}`;
// Messages of one room in ONE database query. since=0 gives the newest `limit`; otherwise everything from `since` on.
async function chatMsgs(kv, room, since, limit) {
  const base = `chat/${room}/`, end = base + '\uffff';
  if (kv.range) {
    const rows = since ? await kv.range(chatKey(room, since), end, limit, false) : (await kv.range(base, end, limit, true)).reverse();
    return rows.map((r) => ({ ...r.value, k: r.key }));
  }
  let out = []; const now = Date.now();
  for (let d = 0; d < (since ? 2 : 14) && (since || out.length < limit); d++) {
    const ks = (await kv.list(`chat/${room}/${ymd(now - d * 864e5)}/`)).sort();
    out = [...(since ? ks.filter((k) => tsOfKey(k) >= since) : ks), ...out];
  }
  return (await Promise.all(out.slice(-limit).map(async (k) => { const m = await kv.get(k); return m && { ...m, k }; }))).filter(Boolean);
}
async function latestAll(kv) {
  if (kv.range) { const r = await kv.range('chat/all/', 'chat/all/\uffff', 1, true); return r.length ? tsOfKey(r[0].key) : 0; }
  for (let d = 0; d < 2; d++) { const ks = (await kv.list(`chat/all/${ymd(Date.now() - d * 864e5)}/`)).sort(); if (ks.length) return tsOfKey(ks[ks.length - 1]); }
  return 0;
}
const MEDIA_CHUNK = 460800, MEDIA_MAX_CHUNKS = 19, MEDIA_KEEP_DAYS = 30;
const MEDIA_OK = { image: ['image/jpeg'], video: ['video/mp4', 'video/webm', 'video/quicktime'] };
const b64ToBytes = (t) => { const bin = atob(t), u = new Uint8Array(bin.length); for (let i = 0; i < bin.length; i++) u[i] = bin.charCodeAt(i); return u; };
const roomAllows = (room, uid) => room === 'all' || (room.startsWith('dm_') && room.split('_').slice(1).includes(uid));
/* Photos and videos in chat: stored in small pieces; served by the /m/<id> address with the person's session token. */
export async function serveMedia({ kv, env }, id, token, rangeHeader) {
  const deny = (st, msg) => new Response(msg, { status: st, headers: { 'Cache-Control': 'no-store' } });
  if (!env.MASTER_PASSCODE) return deny(500, 'Server not set up');
  const sess = token ? await unsign(env, token) : null; if (!sess) return deny(401, 'Please sign in again');
  const [staff, meta] = await Promise.all([kv.get('staff'), kv.get('media/' + id + '/m')]);
  const me = (staff || []).find((s) => s.id === sess.uid); if (!me) return deny(401, 'Please sign in again');
  if (me.role !== 'master') { const a = await kv.get('acct/' + me.id); if (!a || a.reset || a.setup) return deny(401, 'Please sign in again'); }
  if (!meta || !meta.done) return deny(404, 'This photo or video is no longer available');
  if (!roomAllows(meta.room, me.id)) return deny(403, 'Not allowed');
  const size = meta.size, ch = MEDIA_CHUNK; let start = 0, end = size - 1, partial = false;
  const m = /^bytes=(\d*)-(\d*)$/.exec(String(rangeHeader || '').trim());
  if (m && (m[1] || m[2])) {
    partial = true;
    if (!m[1]) { start = Math.max(0, size - Number(m[2])); } else { start = Number(m[1]); if (m[2]) end = Math.min(end, Number(m[2])); }
    end = Math.min(end, start + ch * 2 - 1, size - 1);
    if (start >= size || start > end) return new Response('', { status: 416, headers: { 'Content-Range': 'bytes */' + size } });
  } else if (meta.n > 3) { partial = true; end = Math.min(size - 1, ch * 2 - 1); } // big video asked without a range: send the first part
  const first = Math.floor(start / ch), last = Math.floor(end / ch), parts = [];
  for (let i = first; i <= last; i++) {
    const c = await kv.get('media/' + id + '/c/' + String(i).padStart(2, '0')); if (typeof c !== 'string') return deny(404, 'This photo or video is no longer available');
    const bytes = b64ToBytes(c), a = i === first ? start - i * ch : 0, b = i === last ? end - i * ch + 1 : bytes.length; parts.push(bytes.subarray(a, b));
  }
  const body = new Uint8Array(end - start + 1); let o = 0; for (const x of parts) { body.set(x, o); o += x.length; }
  const h = { 'Content-Type': meta.mime, 'Content-Length': String(body.length), 'Accept-Ranges': 'bytes', 'Cache-Control': 'private, max-age=604800', 'X-Content-Type-Options': 'nosniff', 'Content-Security-Policy': "default-src 'none'; sandbox" };
  if (partial) { h['Content-Range'] = `bytes ${start}-${end}/${size}`; return new Response(body, { status: 206, headers: h }); }
  return new Response(body, { status: 200, headers: h });
}
const readWeek = async (kv, mon) => kv.range
  ? Object.assign({}, ...(await kv.range('roster/' + mon + '/', 'roster/' + mon + '/\uffff', 16, false)).map((r) => r.value).filter(Boolean))
  : Object.assign({}, ...(await Promise.all(SHARDS.map((h) => kv.get('roster/' + mon + '/' + h)))).filter(Boolean));
const defaultCfg = () => ({
  depts: ['Management', 'Emergency', 'ICU', 'General Ward', 'Pharmacy'],
  tpl: [
    { id: 't1', name: 'Morning', start: '07:00', end: '15:00', color: '#0369a1' },
    { id: 't2', name: 'Evening', start: '15:00', end: '23:00', color: '#b45309' },
    { id: 't3', name: 'Night', start: '23:00', end: '07:00', color: '#4338ca' },
  ],
  zone: { name: 'City General Hospital', lat: 28.6139, lng: 77.2090, radius: 200 },
});
const masterRec = (old = {}) => ({ id: MASTER_ID, name: 'Sohail Ahmad', role: 'master', designation: old.designation == null ? 'Master Admin' : old.designation, dept: old.dept || 'Management', email: old.email || '' });
async function addLog(kv, name, who, msg, tz, cap = 300) {
  const l = (await kv.get(name)) || []; l.unshift({ ts: Date.now(), t: stamp(tz), who, msg }); await kv.set(name, l.slice(0, cap));
}
const r5 = (x) => Math.round(x * 1e5) / 1e5;
async function scanRows(kv, prefix, limit, desc) {
  if (kv.range) return kv.range(prefix, prefix + '\uffff', limit, desc);
  const ks = (await kv.list(prefix)).sort(); if (desc) ks.reverse();
  return Promise.all(ks.slice(0, limit).map(async (key) => ({ key, value: await kv.get(key) })));
}
const attRow = (key, v, names, type, own) => {
  const q = key.split('/'), id = own ? q[1] : q[2], date = own ? q[2] : q[1], hhmm = q[3];
  return { type, id, name: (names.get(id) || {}).name || id, date, time: hhmm.slice(0, 2) + ':' + hhmm.slice(2), d: Number(q[4]), ...(v && typeof v === 'object' && v.lat != null ? { lat: v.lat, lng: v.lng } : {}) };
};
// everything recorded on one day: clock-ins, clock-outs and blocked attempts (outside the zone)
async function listAtt(kv, prefixDate, names) {
  const date = prefixDate.split('/')[1];
  const parts = await Promise.all([['att', 'in'], ['ato', 'out'], ['atx', 'blocked']].map(async ([pre, type]) => (await scanRows(kv, pre + '/' + date + '/', 2000, false)).map((r) => attRow(r.key, r.value, names, type, false))));
  return parts.flat().sort((x, y) => y.time.localeCompare(x.time));
}
async function listOwnAtt(kv, id, names) {
  const parts = await Promise.all([['attp', 'in'], ['atop', 'out']].map(async ([pre, type]) => (await scanRows(kv, pre + '/' + id + '/', 30, true)).map((r) => attRow(r.key, r.value, names, type, true))));
  return parts.flat().sort((x, y) => (y.date + y.time).localeCompare(x.date + x.time));
}
// Is this person clocked in right now (clock-in with no later clock-out, within the last 16 hours)?
async function openSession(kv, id, w) {
  const t0 = Date.UTC(w.y, w.m - 1, w.d), dates = [ymd(t0), ymd(t0 - 864e5)], now = Date.UTC(w.y, w.m - 1, w.d, w.h, w.mi);
  const keyz = async (pre) => (await Promise.all(dates.map((d) => kv.list(`${pre}/${id}/${d}/`)))).flat().map((k) => { const q = k.split('/'); return q[2] + q[3]; }).sort();
  const [ins, outs] = await Promise.all([keyz('attp'), keyz('atop')]), li = ins[ins.length - 1], lo = outs[outs.length - 1];
  const ms = (x) => Date.UTC(+x.slice(0, 4), +x.slice(5, 7) - 1, +x.slice(8, 10), +x.slice(10, 12), +x.slice(12, 14));
  return { li, lo, open: !!li && (!lo || lo < li) && now - ms(li) < 16 * 3600e3 };
}
// The shift this person is on (or about to start within an hour) right now, if any.
async function onShiftNow(kv, cfg, me, w) {
  const nowWall = Date.UTC(w.y, w.m - 1, w.d, w.h, w.mi), tplBy = new Map(cfg.tpl.map((t) => [t.id, t]));
  for (const o of [-1, 0]) {
    const date = ymd(Date.UTC(w.y, w.m - 1, w.d) + o * 864e5), part = (await kv.get('roster/' + mondayOf(date) + '/' + shardOf(me.id))) || {};
    for (const tid of asList(part[me.id + '|' + date])) {
      const t = tplBy.get(tid); if (!t) continue;
      const [sh, sm] = t.start.split(':').map(Number), [eh, em] = t.end.split(':').map(Number), [y, m, d] = date.split('-').map(Number);
      const st = Date.UTC(y, m - 1, d, sh, sm); let en = Date.UTC(y, m - 1, d, eh, em); if (en <= st) en += 864e5;
      if (nowWall >= st - 60 * 6e4 && nowWall <= en) return t;
    }
  }
  return null;
}

/* ---------- bulk roster changes (used by Import Roster and the AI Assistant) ---------- */
const byStart = (order) => (a, b) => order.get(a).localeCompare(order.get(b));
async function resolveChanges(kv, cfg, byId, list) {
  const tplIds = new Set(cfg.tpl.map((t) => t.id)), order = new Map(cfg.tpl.map((t) => [t.id, t.start])), problems = [], uniq = new Map();
  for (const c of list) {
    const s = byId.get(String(c.sid || '')), dt = String(c.dt || ''), mode = ['set', 'add', 'remove'].includes(c.mode) ? c.mode : 'set';
    const tids = [...new Set((Array.isArray(c.tids) ? c.tids : []).map(String))];
    if (!s) { problems.push('Unknown staff member ' + clean(c.sid, 30)); continue; }
    if (!validDate(dt)) { problems.push('Invalid date for ' + s.name); continue; }
    if (tids.length > 8 || tids.some((t) => !tplIds.has(t))) { problems.push('Unknown shift for ' + s.name + ' on ' + dt); continue; }
    // department each shift is worked in, only kept when it differs from the person's own department
    const dm = {};
    if (typeof c.workDept === 'string' && c.workDept) for (const t of tids) dm[t] = c.workDept;
    if (c.depts && typeof c.depts === 'object') for (const [t, d] of Object.entries(c.depts)) if (tids.includes(t)) dm[t] = d;
    for (const [t, d] of Object.entries(dm)) { const real = matchName(cfg.depts, d); if (!real) { problems.push('Unknown department "' + clean(d, 30) + '" for ' + s.name); delete dm[t]; } else if (real === s.dept) delete dm[t]; else dm[t] = real; }
    uniq.set(s.id + '|' + dt, { s, dt, mode, tids, depts: dm });
  }
  const valid = [...uniq.values()], maps = {};
  await Promise.all([...new Set(valid.map((v) => mondayOf(v.dt)))].map(async (w) => { maps[w] = await readWeek(kv, w); }));
  const rows = []; let noop = 0; const cmp = byStart(order), sk = (o) => JSON.stringify(Object.keys(o).sort().map((k) => [k, o[k]]));
  for (const v of valid) {
    const wk = maps[mondayOf(v.dt)], key = v.s.id + '|' + v.dt;
    if (asList(wk[key]).includes('LEAVE')) { problems.push(v.s.name + ' is on approved leave on ' + v.dt + ' (skipped)'); continue; }
    const before = asList(wk[key]).filter((t) => tplIds.has(t)).sort(cmp), dm0 = wk['D|' + key] || {}, beforeD = {};
    for (const t of before) if (dm0[t]) beforeD[t] = dm0[t];
    const after = (v.mode === 'add' ? [...new Set([...before, ...v.tids])] : v.mode === 'remove' ? before.filter((t) => !v.tids.includes(t)) : v.tids).slice().sort(cmp);
    const afterD = v.mode === 'add' ? { ...beforeD, ...v.depts } : v.mode === 'remove' ? { ...beforeD } : { ...v.depts };
    for (const t of Object.keys(afterD)) if (!after.includes(t)) delete afterD[t];
    if (before.length === after.length && before.every((x, i) => x === after[i]) && sk(beforeD) === sk(afterD)) { noop++; continue; }
    rows.push({ sid: v.s.id, dt: v.dt, before, after, beforeDepts: beforeD, depts: afterD });
  }
  return { rows, noop, problems };
}
async function applyRows(kv, rows) {
  const groups = new Map();
  for (const r of rows) { const k = 'roster/' + mondayOf(r.dt) + '/' + shardOf(r.sid); if (!groups.has(k)) groups.set(k, []); groups.get(k).push(r); }
  await Promise.all([...groups].map(async ([k, rs]) => {
    const part = (await kv.get(k)) || {};
    for (const r of rs) {
      const key = r.sid + '|' + r.dt, dm = {};
      for (const t of r.after) if (r.depts && r.depts[t]) dm[t] = r.depts[t];
      if (r.after.length) part[key] = r.after; else delete part[key];
      if (Object.keys(dm).length) part['D|' + key] = dm; else delete part['D|' + key];
    }
    await kv.set(k, part);
  }));
}
function previewOf(rows, noop, problems, cfg, byId) {
  const nm = new Map(cfg.tpl.map((t) => [t.id, t.name])), ids = new Set(rows.map((r) => r.sid)), dates = rows.map((r) => r.dt).sort();
  return {
    total: rows.length, noop, people: ids.size, from: dates[0] || '', to: dates[dates.length - 1] || '', problems: problems.slice(0, 40), moreProblems: Math.max(0, problems.length - 40),
    sample: rows.slice(0, 300).map((r) => ({ id: r.sid, name: (byId.get(r.sid) || {}).name || r.sid, home: (byId.get(r.sid) || {}).dept || '', dt: r.dt, before: r.before.map((t) => nm.get(t) + (r.beforeDepts && r.beforeDepts[t] ? ' → ' + r.beforeDepts[t] : '')), after: r.after.map((t) => nm.get(t) + (r.depts && r.depts[t] ? ' → ' + r.depts[t] : '')) })),
  };
}

/* ---------- AI assistant plumbing (the AI only PROPOSES; nothing is saved without Confirm) ---------- */
async function callAI(env, system, user, totalMs = 8500, strong = false, ex = {}) {
  const key = env.AI_API_KEY || env.GEMINI_API_KEY;
  if (!key && !env.AI) fail(400, 'The AI assistant is not switched on yet. The Master Admin needs to add AI_API_KEY in Cloudflare (see the guide, Part F).');
  const provider = String(env.AI_PROVIDER || 'gemini').toLowerCase();
  // A fast "lite" model first (quick and rarely overloaded), the regular one as backup. AI_MODEL overrides both.
  const models = env.AI_MODEL ? [env.AI_MODEL] : provider === 'gemini' ? (strong ? ['gemini-flash-latest', 'gemini-flash-lite-latest'] : ['gemini-flash-lite-latest', 'gemini-flash-latest']) : [provider === 'anthropic' ? 'claude-haiku-5-5' : 'gpt-4o-mini'];
  const t0 = Date.now(); let last = 'no answer';
  const attempt = async (model, ms) => {
    const ctl = new AbortController(), timer = setTimeout(() => ctl.abort(), ms);
    try {
      let r;
      if (provider === 'gemini') {
        r = await fetch(`https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(model)}:generateContent`, { method: 'POST', signal: ctl.signal, headers: { 'Content-Type': 'application/json', 'x-goog-api-key': key },
          body: JSON.stringify({ systemInstruction: { parts: [{ text: system }] }, contents: [{ role: 'user', parts: [...(ex.images || []).map((i) => ({ inlineData: { mimeType: i.mime, data: i.data } })), { text: user }] }], generationConfig: { temperature: 0, responseMimeType: 'application/json', ...(ex.maxOut ? { maxOutputTokens: ex.maxOut } : {}) } }) });
      } else if (provider === 'anthropic') {
        r = await fetch('https://api.anthropic.com/v1/messages', { method: 'POST', signal: ctl.signal, headers: { 'x-api-key': key, 'anthropic-version': '2023-06-01', 'content-type': 'application/json' },
          body: JSON.stringify({ model, max_tokens: Math.min(ex.maxOut || 3000, 8000), temperature: 0, system, messages: [{ role: 'user', content: (ex.images || []).length ? [...ex.images.map((i) => ({ type: 'image', source: { type: 'base64', media_type: i.mime, data: i.data } })), { type: 'text', text: user }] : user }] }) });
      } else {
        r = await fetch((env.AI_BASE_URL || 'https://api.openai.com/v1').replace(/\/$/, '') + '/chat/completions', { method: 'POST', signal: ctl.signal, headers: { Authorization: 'Bearer ' + key, 'Content-Type': 'application/json' },
          body: JSON.stringify({ model, temperature: 0, response_format: { type: 'json_object' }, ...(ex.maxOut ? { max_tokens: Math.min(ex.maxOut, 16000) } : {}), messages: [{ role: 'system', content: system }, { role: 'user', content: (ex.images || []).length ? [...ex.images.map((i) => ({ type: 'image_url', image_url: { url: 'data:' + i.mime + ';base64,' + i.data } })), { type: 'text', text: user }] : user }] }) });
      }
      const j = await r.json().catch(() => ({}));
      if (!r.ok) {
        if ((r.status === 401 || r.status === 403) && env.AI) return { retry: true, why: 'key refused' };
        if (r.status === 401 || r.status === 403) fail(502, `The AI service refused the key (${r.status}). Check AI_API_KEY in Cloudflare. ${clean((j.error && (j.error.message || j.error)) || '', 120)}`);
        if ([400, 404, 408, 429, 500, 502, 503, 504].includes(r.status)) return { retry: true, why: String(r.status) };
        fail(502, `The AI service refused the request (${r.status}). ${clean((j.error && (j.error.message || j.error)) || '', 140)}`);
      }
      const text = provider === 'gemini' ? ((j.candidates || [])[0]?.content?.parts || []).map((x) => x.text || '').join('')
        : provider === 'anthropic' ? (j.content || []).map((x) => x.text || '').join('') : j.choices?.[0]?.message?.content || '';
      const t = String(text).replace(/^```(?:json)?/i, '').replace(/```\s*$/, '').trim();
      try { return { ok: true, data: JSON.parse(t) }; } catch (e) { const m = t.match(/\{[\s\S]*\}/); if (m) { try { return { ok: true, data: JSON.parse(m[0]) }; } catch (e2) { /* next */ } } return { retry: true, why: 'unexpected answer' }; }
    } catch (e) {
      if (e instanceof HttpError) throw e;
      return { retry: true, why: e && e.name === 'AbortError' ? 'too slow' : 'no connection' };
    } finally { clearTimeout(timer); }
  };
  for (let i = 0; key && i < models.length; i++) {
    const left = totalMs - (Date.now() - t0); if (left < 1200) break;
    const r = await attempt(models[i], i < models.length - 1 ? Math.min(left, ex.perMs || (strong ? 9500 : 5500)) : left);
    if (r.ok) return r.data; last = r.why;
  }
  // Backup: Cloudflare's own AI (only when the AI binding is set up in wrangler.jsonc). Used when the main AI is busy or limited.
  if (env.AI && typeof env.AI.run === 'function' && !(ex.images || []).length) {
    try {
      const res = await Promise.race([env.AI.run(env.AI_FALLBACK_MODEL || '@cf/meta/llama-3.3-70b-instruct-fp8-fast', { messages: [{ role: 'system', content: system }, { role: 'user', content: user }], max_tokens: 4096, temperature: 0 }), new Promise((_, rej) => setTimeout(() => rej(new Error('slow')), 20000))]);
      const raw = res && res.response, t = (typeof raw === 'string' ? raw : JSON.stringify(raw || {})).replace(/^```(?:json)?/i, '').replace(/```\s*$/, '').trim();
      try { return JSON.parse(t); } catch (e) { const m = t.match(/\{[\s\S]*\}/); if (m) return JSON.parse(m[0]); }
    } catch (e) { last = last + ' / backup AI: ' + clean(e && e.message, 40); }
  }
  fail(503, `The AI service is busy or slow right now (${last}). Please try again in a minute.`);
}
const PLAN_SYSTEM = `You convert a hospital roster manager's request into JSON. Output ONLY one JSON object: {"reply": string, "ops": [ {"ids": [staff ids], "dept": string|null, "all": boolean, "from": "YYYY-MM-DD", "to": "YYYY-MM-DD", "weekdays": ["mon","tue",...]|null, "shifts": [shift names], "workDept": string|null, "mode": "set"|"add"|"remove"|"clear"} ], "gen": object|null}.
Rules:
- "reply" is one or two plain sentences saying exactly what you understood, including the exact dates (for example "Morning shift for Anita Rao from Tue 27 Oct to Mon 2 Nov"), or a short question if something is unclear.
- Use ONLY staff ids listed under CANDIDATES. If a name is not clearly one candidate, return "ops": [] and ask which person is meant. Never invent ids or shift names.
- Use ONLY shift names listed under SHIFTS, written exactly as listed.
- mode "set" = replace that day's shifts with exactly these shifts; "add" = keep existing shifts and add these (use for "also", "in addition", "add"); "remove" = take these shifts away; "clear" = remove every shift (day off, "clear", "cancel all"). When the user simply says "assign", use "set".
- Use dept (exact name from DEPARTMENTS) for "everyone in ICU"; use all=true only when the user clearly says everyone/all staff; otherwise use ids.
- RESOLVED DATES (when given) are exact: use them as written. A whole month means its first to last day: never stop early. NAME HINTS are worked out by the server and already allow spelling mistakes and nicknames: when a hint maps a name to exactly one person, use that person and do NOT ask the manager to confirm; ask only when a hint lists several people or nothing fits.
- A person can work a shift in a DIFFERENT department than their own. When the manager says someone should work, cover, help or float "in ICU" / "at the Emergency", put that department in "workDept" (exact name from DEPARTMENTS) on that op. "dept" only chooses WHO ("everyone in Ward"); "workDept" says WHERE they work. Example: "put Raja on night in ICU tomorrow" = {"ids":[Raja's id],"workDept":"ICU","shifts":["NIGHT"],"mode":"set",...}. Leave "workDept" null when they stay in their own department.
- In "gen" set "crossDept": true only when the manager allows using staff from other departments to fill gaps (words like borrow, help from other departments, float, cover shortages with anyone free). Otherwise false, so people stay in their own department.
- QUESTIONS: when the manager asks who is working, free, on leave or who could cover a shift, answer in "reply" from the ROSTER SNAPSHOT (names exactly as listed, short, with the department), with "ops": [] and "gen": null. Suggest people marked FREE for that day. Never guess beyond the snapshot; say so if the date is outside it.
- DEPARTMENT AND SHIFT HINTS fix spelling mistakes ("emergancy", "nite"): trust them. If the request has several parts, return several ops.
- Dates: use the CALENDAR to resolve words. "next N days" starts TOMORROW and covers N days. "this week" = Monday to Sunday of the current week; "next week" = Monday to Sunday of the following week. "today" and "tomorrow" are single days. A weekday name means the next such date from today. Set "from" and "to" (inclusive); use "weekdays" only when the user restricts days (for example "weekdays only" = mon..fri). Never cover more than 62 days.
- AUTO-PLANNING: when the manager wants shifts arranged automatically under a rule (for example "assign everyone shifts so nobody works back to back", "give everyone a day off between shifts", "at least 12 hours rest", "rotate fairly"), return "ops": [] and fill "gen": {"ids": [staff ids], "dept": string|null, "all": boolean, "from": "YYYY-MM-DD", "to": "YYYY-MM-DD", "shifts": [shift names, or [] for all shifts], "restHours": number, "perShift": number|null, "maxPerWeek": number|null, "offWeekdays": ["sun",...]|null, "deptShifts": {"DEPARTMENT": [shift names]}|null, "crossDept": boolean, "replace": boolean}. Otherwise "gen" is null.
- restHours is the minimum gap in hours between the END of one shift and the START of the same person's next shift. Convert the manager's words: "N hours rest" = N; "N days off in between" = N*24; "a day gap", "no back to back", "not consecutive" with no number = 24 (a person on the Morning shift today may next work tomorrow night). If the manager gives no rule at all, return "gen": null and ask in "reply" how much rest is needed.
- perShift only when the manager says how many people are needed on each shift each day; maxPerWeek only when a weekly limit is stated; deptShifts only when the manager says certain departments need only some shifts (for example "Reception only needs Morning" = {"RECEPTION": ["Morning"]}, using exact department names); offWeekdays only for fixed days off for everybody; replace is true only when told to overwrite or redo existing shifts. Dates follow the same rules as above. For "gen", "reply" says the rule and the dates you understood.
- With "gen", ALSO list the manager's personal requests in "ops" (they are kept exactly and everything else is planned around them): a day off = {"ids":[..],"from":D,"to":D,"shifts":[],"mode":"clear"}; a required shift = the same with "shifts":[name] and "mode":"set". Departments are planned separately, so never invent per-person ops for coverage.
- If the manager only asks to avoid overlaps or a night shift followed by a morning shift, use restHours 12. If the manager mentions weekly offs or days off each week, use maxPerWeek 5 (or the number they state). Use replace true when asked to create, make or generate a (complete or new) roster for a period; false when asked to fill gaps or add to what exists.
- If the request is not about the roster, return "ops": [] and a short helpful reply.`;
const PARSE_SYSTEM = `You read a hospital duty roster that arrives as messy text (copied from a spreadsheet, Word file, PDF, photo, chat or handwritten notes) and list EVERY roster entry. Output ONLY one JSON object: {"rows": [[person, date, shifts], ...]}.
- person: the staff name or id exactly as written. If one cell lists several people, output one row per person.
- date: YYYY-MM-DD. Work dates out from column or row headings, titles such as "November 2026", day numbers, weekday names (use WEEKSTART as the Monday of the roster week and TODAY for the year), or day/month/year (day first unless the text clearly shows month first). A range such as "1-5 Nov" means one row for each day.
- shifts: shift names joined by "+" (for example "Morning+Evening"). Use ONLY names from SHIFTS and map abbreviations (M, E, N, A, G), shift numbers, and times (for example "7-3", "0700-1500") onto them. If nothing in SHIFTS fits, copy the label exactly as written. Use "OFF" for day off, weekly off, rest, holiday or leave.
- Layouts vary: staff down the side with dates across, dates down the side, one line per person per day, shifts as headings with names listed under them, calendar grids with the day number in each box, or free sentences. A heading that is a shift, date or department applies to the lines under it.
- Skip totals, counts, legends, signatures, remarks and empty cells. Never invent entries or dates.`;
const PARSE_GRID_SYSTEM = `You transcribe a roster table from a photo, screenshot or scan. Output ONLY one JSON object: {"grid": [[cell, cell, ...], ...]} with one inner array per table row, in reading order, keeping every column so cells line up (use "" for an empty cell). Include the heading rows (dates, weekdays, shift names) and the name column exactly as written. If there are several tables, put them one after another with an empty row between. If the picture is a calendar, give one row per week. Copy text exactly; do not interpret, fix or invent anything. Ignore decoration.`;
const DAYS = ['sun', 'mon', 'tue', 'wed', 'thu', 'fri', 'sat'];

/* ---------- auto-planner: builds a roster that follows ANY rest rule the manager states (the AI only reads the rules; this code does the planning) ---------- */
async function genRoster(kv, g, cfg, staff, fixedChanges = []) {
  const problems = [], out = { changes: [], problems, note: '' };
  const from = clean(g.from, 10), to = clean(g.to || g.from, 10);
  if (!validDate(from) || !validDate(to) || to < from) { problems.push('The dates in that request were not clear.'); return out; }
  const span = (Date.parse(to) - Date.parse(from)) / 864e5 + 1;
  if (span > 62) { problems.push('That covers more than 62 days. Please ask for a shorter period.'); return out; }
  const rest = Number(g.restHours);
  if (g.restHours == null || g.restHours === '' || !Number.isFinite(rest) || rest < 0 || rest > 240) { problems.push('Please say how much rest is needed between two shifts of the same person (for example 24 hours, or 2 days).'); return out; }
  const restMs = rest * 36e5, byName = new Map(cfg.tpl.map((t) => [t.name.toLowerCase(), t])), tplById = new Map(cfg.tpl.map((t) => [t.id, t]));
  let tpls = [];
  for (const nme of Array.isArray(g.shifts) ? g.shifts : []) { const mn = matchName(cfg.tpl.map((t) => t.name), nme), t = mn ? byName.get(mn.toLowerCase()) : null; if (!t) { problems.push('Unknown shift "' + clean(nme, 30) + '".'); return out; } if (!tpls.includes(t)) tpls.push(t); }
  if (!tpls.length) tpls = cfg.tpl.slice();
  if (!tpls.length) { problems.push('There are no shift templates yet.'); return out; }
  tpls.sort((a, b) => a.start.localeCompare(b.start));
  let who = [];
  const byId = new Map(staff.map((x) => [x.id, x]));
  if (g.all === true) who = staff.filter((x) => x.role !== 'master');
  else if (g.dept) { const dn = matchName(cfg.depts, g.dept); if (!dn) { problems.push('Unknown department "' + clean(g.dept, 30) + '".'); return out; } who = staff.filter((x) => x.dept === dn && x.role !== 'master'); }
  else who = (Array.isArray(g.ids) ? g.ids : []).map((i) => byId.get(String(i))).filter(Boolean);
  who = [...new Set(who)].slice(0, 150);
  if (!who.length) { problems.push('No matching staff members were found.'); return out; }
  const win = (d, t) => { const [y, m, dd] = d.split('-').map(Number), [sh, sm] = t.start.split(':').map(Number), [eh, em] = t.end.split(':').map(Number), st = Date.UTC(y, m - 1, dd, sh, sm); let en = Date.UTC(y, m - 1, dd, eh, em); if (en <= st) en += 864e5; return { st, en }; };
  const fmt = (d) => d.slice(8) + '/' + d.slice(5, 7);
  const lo = ymd(Date.parse(from) - 2 * 864e5), hi = ymd(Date.parse(to) + 2 * 864e5), allDays = [];
  for (let t = Date.parse(lo); t <= Date.parse(hi); t += 864e5) allDays.push(ymd(t));
  const maps = await Promise.all([...new Set(allDays.map(mondayOf))].map((w) => readWeek(kv, w))), roster = Object.assign({}, ...maps);
  const replace = g.replace === true, offDays = new Set((Array.isArray(g.offWeekdays) ? g.offWeekdays : []).map((x) => String(x).slice(0, 3).toLowerCase()));
  const maxWk = Number(g.maxPerWeek) >= 1 ? Math.floor(Number(g.maxPerWeek)) : 0;
  // the manager's personal requests (a day off, a required shift) are kept exactly; everything else is planned around them
  const reqOff = new Map(), reqShift = new Map(), reqDept = new Map(), inWho = new Set(who.map((x) => x.id));
  const crossOn = g.crossDept === true;
  for (const c of fixedChanges) {
    const pass = { sid: c.sid, dt: c.dt, tids: c.tids, mode: c.mode, ...(c.workDept ? { workDept: c.workDept } : {}) };
    if (!inWho.has(c.sid) || c.dt < from || c.dt > to || !['set', 'add'].includes(c.mode)) { out.changes.push(pass); continue; }
    if (!c.tids.length) { if (!reqOff.has(c.sid)) reqOff.set(c.sid, new Set()); reqOff.get(c.sid).add(c.dt); }
    else { if (!reqShift.has(c.sid)) reqShift.set(c.sid, new Map()); reqShift.get(c.sid).set(c.dt, c.tids); if (c.workDept) reqDept.set(c.sid + '|' + c.dt, c.workDept); }
  }
  const buildPerson = (s, lender) => {
    const p = { s, fixed: [], leave: new Set(), busy: new Set(), had: new Set(), wk: {}, count: 0, last: null, lastEnd: -Infinity, off: reqOff.get(s.id) || new Set(), forced: new Map() }, rs = reqShift.get(s.id) || new Map();
    for (const d of allDays) {
      const list = asList(roster[s.id + '|' + d]);
      if (list.includes('LEAVE')) p.leave.add(d);
      for (const tid of list) {
        const t = tplById.get(tid); if (!t) continue;
        if (!lender && ((replace && d >= from && d <= to) || p.off.has(d) || rs.has(d))) { p.had.add(d); continue; }
        const w = win(d, t); p.fixed.push({ ...w, lab: t.name + ' ' + fmt(d) }); p.busy.add(d); p.wk[mondayOf(d)] = (p.wk[mondayOf(d)] || 0) + 1;
        if (d < from && w.en > p.lastEnd) p.lastEnd = w.en;
      }
    }
    for (const [d, tids] of rs) {
      if (p.leave.has(d)) { problems.push(`${s.name} is on approved leave on ${fmt(d)}, so the requested shift was not added.`); continue; }
      const arr = []; for (const tid of tids) { const t = tplById.get(tid); if (!t) continue; const w = win(d, t); arr.push({ tid, w }); p.fixed.push({ ...w, lab: t.name + ' ' + fmt(d), forced: true }); }
      if (arr.length) { p.forced.set(d, arr); p.busy.add(d); }
    }
    return p;
  };
  const people = who.map((s) => buildPerson(s, false));
  const lenders = crossOn ? staff.filter((x) => x.role !== 'master' && !inWho.has(x.id)).slice(0, 150).map((s) => buildPerson(s, true)) : [];
  const wanted = Number(g.perShift) >= 1 ? Math.floor(Number(g.perShift)) : 0;
  const canWork = (p, w, d) => {
    if (p.leave.has(d) || p.busy.has(d) || p.off.has(d)) return false;
    if (p.last && w.st - p.last.en < restMs) return false;
    for (const q of p.fixed) { const gap = w.st >= q.en ? w.st - q.en : q.st >= w.en ? q.st - w.en : -1; if (gap < restMs) return false; }
    return true;
  };
  const better = (a, b) => a.count !== b.count ? a.count < b.count : a.lastEnd !== b.lastEnd ? a.lastEnd < b.lastEnd : a.s.id < b.s.id;
  const init = new Map(people.map((p) => [p, { lastEnd: p.lastEnd, busy: new Set(p.busy), wk: { ...p.wk } }]));
  // one full planning pass for ONE department, with "perShift" people wanted on every shift every day
  const plan = (grp, perShift, T) => {
    grp.forEach((p) => { const i = init.get(p); p.count = 0; p.last = null; p.lastEnd = i.lastEnd; p.busy = new Set(i.busy); p.wk = { ...i.wk }; });
    const gen = new Map(), perTpl = T.map(() => 0), lack = T.map(() => []); let total = 0, short = 0, dayN = 0; const need = [];
    for (let i = 0; i < span; i++) {
      const d = ymd(Date.parse(from) + i * 864e5), wk = mondayOf(d), wins = T.map((t) => win(d, t)), counts = T.map(() => 0);
      for (const p of grp) {
        const f = p.forced.get(d); if (!f) continue;
        gen.set(p.s.id + '|' + d, f.map((x) => x.tid));
        for (const x of f) { const ti = T.findIndex((t) => t.id === x.tid); if (ti >= 0) { counts[ti]++; perTpl[ti]++; } total++; p.count++; p.last = x.w; p.lastEnd = x.w.en; p.wk[wk] = (p.wk[wk] || 0) + 1; }
      }
      if (offDays.has(DAYS[new Date(d + 'T00:00:00Z').getUTCDay()])) continue;
      dayN++;
      for (let round = 0; round < perShift; round++) for (let ti = 0; ti < T.length; ti++) {
        if (counts[ti] >= perShift) continue;
        let best = null;
        for (const p of grp) { if (!canWork(p, wins[ti], d)) continue; if (maxWk && (p.wk[wk] || 0) >= maxWk) continue; if (!best || better(p, best)) best = p; }
        if (!best) continue;
        counts[ti]++; perTpl[ti]++; total++; best.count++; best.last = wins[ti]; best.lastEnd = wins[ti].en; best.busy.add(d); best.wk[wk] = (best.wk[wk] || 0) + 1;
        gen.set(best.s.id + '|' + d, [T[ti].id]);
      }
      counts.forEach((c, ti) => { if (c < perShift) { short++; lack[ti].push(d); need.push({ ti, d, n: perShift - c, filled: 0 }); } });
    }
    return { gen, perTpl, total, short, lack, dayN, need };
  };
  // Without a number from the manager: each department gets the most people per shift that can be kept the same EVERY day under the rules.
  const dsh = g.deptShifts && typeof g.deptShifts === 'object' ? g.deptShifts : {};
  const shiftsFor = (dept) => { const want = dsh[dept]; if (!Array.isArray(want) || !want.length) return tpls; const l = tpls.filter((t) => want.some((n) => String(n).trim().toLowerCase() === t.name.toLowerCase())); return l.length ? l : tpls; };
  const planFor = (grp, T) => {
    const len = T.reduce((a, t) => { const w = win('2000-01-01', t); return a + (w.en - w.st); }, 0) / T.length / 36e5;
    let cap = grp.length * Math.min(1, 24 / (len + rest)); if (maxWk) cap = Math.min(cap, grp.length * maxWk / 7);
    let ps = wanted || Math.max(1, Math.ceil(cap / T.length)), res = plan(grp, ps, T);
    if (!wanted) while (res.short > 0 && ps > 1) { ps--; res = plan(grp, ps, T); }
    return { ps, res };
  };
  const groups = new Map();
  for (const p of people) { const k = p.s.dept || 'No department'; if (!groups.has(k)) groups.set(k, []); groups.get(k).push(p); }
  const gen = new Map(), lentD = new Map(), perTplAll = new Map(), results = []; let total = 0, lentN = 0; const shortages = [];
  for (const [dept, grp] of groups) {
    const T = shiftsFor(dept), { ps, res } = planFor(grp, T);
    res.gen.forEach((v, k) => gen.set(k, v)); res.perTpl.forEach((c, i) => perTplAll.set(T[i].name, (perTplAll.get(T[i].name) || 0) + c)); total += res.total;
    results.push({ dept, T, ps, res });
  }
  // forced shifts that are worked in another department
  for (const [k, d] of reqDept) { const [sid] = k.split('|'), p = people.find((x) => x.s.id === sid), dn = matchName(cfg.depts, d); if (p && dn && dn !== p.s.dept && gen.has(k)) lentD.set(k, Object.fromEntries(gen.get(k).map((t) => [t, dn]))); }
  // when allowed: fill gaps in one department with free staff from other departments (never breaking rest or weekly limits)
  if (crossOn) {
    const planned = new Map(); for (const [k, tids] of gen) { const [sid, d] = k.split('|'); if (!planned.has(sid)) planned.set(sid, []); for (const tid of tids) { const t = tplById.get(tid); if (t) planned.get(sid).push(win(d, t)); } }
    const allP = [...people, ...lenders], needs = [];
    for (const r of results) for (const n of r.res.need) needs.push({ ...n, dept: r.dept, T: r.T, ref: n });
    needs.sort((a, b) => a.d.localeCompare(b.d));
    for (const nd of needs) {
      const t = nd.T[nd.ti], w = win(nd.d, t), wk = mondayOf(nd.d);
      for (let k = 0; k < nd.n; k++) {
        let best = null, bestN = Infinity;
        for (const p of allP) {
          if (p.s.dept === nd.dept || p.leave.has(nd.d) || p.off.has(nd.d) || p.busy.has(nd.d) || gen.has(p.s.id + '|' + nd.d)) continue;
          const mine = planned.get(p.s.id) || [], all = [...mine, ...p.fixed];
          if (!all.every((q) => { const gap = w.st >= q.en ? w.st - q.en : q.st >= w.en ? q.st - w.en : -1; return gap >= restMs; })) continue;
          if (maxWk && all.filter((q) => mondayOf(ymd(q.st)) === wk).length >= maxWk) continue;
          if (mine.length < bestN) { best = p; bestN = mine.length; }
        }
        if (!best) break;
        gen.set(best.s.id + '|' + nd.d, [t.id]); lentD.set(best.s.id + '|' + nd.d, { [t.id]: nd.dept }); best.busy.add(nd.d);
        if (!planned.has(best.s.id)) planned.set(best.s.id, []); planned.get(best.s.id).push(w); nd.ref.filled++; lentN++; total++; perTplAll.set(t.name, (perTplAll.get(t.name) || 0) + 1);
      }
    }
  }
  for (const r of results) r.res.lack.forEach((days, ti) => {
    const open = days.filter((d) => { const n = r.res.need.find((x) => x.ti === ti && x.d === d); return !n || n.filled < n.n; });
    if (open.length) shortages.push(`Shortage - ${r.dept}: ${r.T[ti].name} ` + (r.ps === 1 ? 'has nobody assigned' : `has fewer than ${r.ps} people`) + ` on ${open.length} of ${r.res.dayN} days` + (open.length <= 6 ? ' (' + open.map(fmt).join(', ') + ')' : '') + '.');
  });
  // double-check every person's final shifts against the rest rule and report conflicts
  const conflicts = [], mine = new Map();
  for (const [k, tids] of gen) { const [sid, d] = k.split('|'); if (!mine.has(sid)) mine.set(sid, []); for (const tid of tids) { const t = tplById.get(tid); if (t) mine.get(sid).push({ ...win(d, t), lab: t.name + ' ' + fmt(d) }); } }
  for (const p of people) {
    const list = [...(mine.get(p.s.id) || []), ...p.fixed.filter((x) => !x.forced)].sort((a, b) => a.st - b.st);
    for (let i = 1; i < list.length; i++) { const gap = list[i].st - list[i - 1].en; if (gap < restMs && conflicts.length < 10) conflicts.push(`Conflict - ${p.s.name}: ${list[i - 1].lab} then ${list[i].lab} leave only ${Math.max(0, Math.round(gap / 36e5))} h of rest` + (gap < 0 ? ' (overlap)' : '') + '. This comes from a request you made.'); }
  }
  for (const [k, tids] of gen) { const [sid, dt] = k.split('|'); out.changes.push({ sid, dt, tids, mode: 'set', ...(lentD.has(k) ? { depts: lentD.get(k) } : {}) }); }
  for (const p of people) for (const d of p.had) if (!gen.has(p.s.id + '|' + d) && !p.leave.has(d)) out.changes.push({ sid: p.s.id, dt: d, tids: [], mode: 'set' });
  if (out.changes.length > 3000) { out.changes = []; problems.push('That would change more than 3000 days. Please ask for a shorter period or fewer people.'); return out; }
  problems.push(...conflicts, ...shortages);
  const cnts = people.map((p) => (mine.get(p.s.id) || []).length), restTxt = rest % 24 === 0 && rest > 0 ? rest / 24 + (rest === 24 ? ' day' : ' days') : rest + ' hours';
  out.note = `Planned ${total} shifts for ${people.length} people, each department planned on its own (${[...perTplAll].map(([n, c]) => n + ' ' + c).join(', ')}). At least ${restTxt} between a person's shifts${maxWk ? ', at most ' + maxWk + ' shifts per week' : ''}. Each person works ${Math.min(...cnts)} to ${Math.max(...cnts)} shifts.` + (lentN ? ` ${lentN} shift${lentN === 1 ? '' : 's'} filled with staff from other departments (marked with an arrow to the department).` : '') + (reqOff.size + reqShift.size ? ' Your personal requests were applied.' : '') + (shortages.length || conflicts.length ? ` I found ${shortages.length} staffing shortage${shortages.length === 1 ? '' : 's'} and ${conflicts.length} conflict${conflicts.length === 1 ? '' : 's'} (listed below).` : ' No shortages or conflicts found.') + ' Nothing is saved until you press Confirm.';
  return out;
}


/* ---------- monthly attendance sheet ---------- */
const rangeRows = async (kv, from, to, limit) => {
  if (kv.range) return kv.range(from, to, limit, false);
  const pre = from.slice(0, from.indexOf('/') + 1), ks = (await kv.list(pre)).filter((k) => k >= from && k < to).sort().slice(0, limit);
  return Promise.all(ks.map(async (key) => ({ key, value: await kv.get(key) })));
};
const wallMs = (date, hhmm) => Date.UTC(+date.slice(0, 4), +date.slice(5, 7) - 1, +date.slice(8, 10), +hhmm.slice(0, 2), +hhmm.slice(2, 4));
async function monthSheet(kv, cfg, month, people, today, own) {
  const Y = +month.slice(0, 4), M = +month.slice(5, 7), nDays = new Date(Date.UTC(Y, M, 0)).getUTCDate(), nextFirst = ymd(Date.UTC(Y, M, 1));
  const ids = new Set(people.map((x) => x.id));
  let inRows, outRows;
  if (own) { const id = people[0].id; [inRows, outRows] = await Promise.all([rangeRows(kv, `attp/${id}/${month}-`, `attp/${id}/${month}-\uffff`, 200), rangeRows(kv, `atop/${id}/${month}-`, `atop/${id}/${nextFirst}\uffff`, 200)]); }
  else [inRows, outRows] = await Promise.all([rangeRows(kv, 'att/' + month + '-', 'att/' + month + '-\uffff', 9000), rangeRows(kv, 'ato/' + month + '-', 'ato/' + nextFirst + '\uffff', 9000)]);
  const ev = (rows, pre) => rows.map((r) => { const q = r.key.split('/'), id = own ? q[1] : q[2], date = own ? q[2] : q[1]; return { id, date, hhmm: q[3], d: Number(q[4]), t: wallMs(date, q[3]) }; }).filter((e) => ids.has(e.id));
  const ins = ev(inRows).sort((a, b) => a.t - b.t), outs = ev(outRows).sort((a, b) => a.t - b.t);
  const mondays = [...new Set(Array.from({ length: nDays }, (_, i) => mondayOf(ymd(Date.UTC(Y, M - 1, i + 1)))))];
  const roster = Object.assign({}, ...(await Promise.all(mondays.map((m) => readWeek(kv, m)))));
  const tplName = new Map(cfg.tpl.map((t) => [t.id, t.name]));
  const byIn = new Map(), byOut = new Map();
  for (const e of ins) { if (!byIn.has(e.id)) byIn.set(e.id, []); byIn.get(e.id).push(e); }
  for (const e of outs) { if (!byOut.has(e.id)) byOut.set(e.id, []); byOut.get(e.id).push(e); }
  const hm = (h) => h.slice(0, 2) + ':' + h.slice(2, 4);
  const rows = people.map((s) => {
    const days = Array.from({ length: nDays }, () => 0); let hours = 0;
    const mine = byIn.get(s.id) || [], os = byOut.get(s.id) || [], used = new Set();
    mine.forEach((inn, i) => {
      const nextIn = mine[i + 1] ? mine[i + 1].t : Infinity, out = os.find((o) => !used.has(o) && o.t > inn.t && o.t < nextIn && o.t - inn.t < 24 * 36e5);
      if (out) used.add(out);
      const di = Number(inn.date.slice(8, 10)) - 1; if (inn.date.slice(0, 7) !== month) return;
      const cell = days[di] || (days[di] = { n: 0 }); cell.n++;
      if (cell.n === 1) { cell.i = hm(inn.hhmm); if (out) { cell.o = hm(out.hhmm); if (out.date !== inn.date) cell.od = out.date.slice(8, 10) + '/' + out.date.slice(5, 7); } }
      if (out) hours += (out.t - inn.t) / 36e5;
    });
    for (let d = 1; d <= nDays; d++) {
      const date = `${month}-${String(d).padStart(2, '0')}`, list = asList(roster[s.id + '|' + date]), cell = days[d - 1] || (days[d - 1] = {});
      if (list.includes('LEAVE')) cell.l = 1;
      const dmap = roster['D|' + s.id + '|' + date] || {}, sh = list.filter((x) => x !== 'LEAVE' && tplName.get(x)).map((x) => tplName.get(x) + (dmap[x] ? ' → ' + dmap[x] : '')); if (sh.length) cell.s = sh;
    }
    return { id: s.id, name: s.name, dept: s.dept || '', des: s.designation || '', days: days.map((c) => (c && Object.keys(c).length ? c : 0)), h: Math.round(hours * 10) / 10 };
  });
  return { month, nDays, today, rows };
}

/* ---------- full backup file: one self-contained web page with everything, readable offline ---------- */
const hesc = (x) => String(x == null ? '' : x).replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
async function collectBackup(kv, cfg, staff, me, tz, at = new Date()) {
  const w = wall(at, tz), today = ymd(Date.UTC(w.y, w.m - 1, w.d)), mgr = me.role !== 'worker', t0 = Date.parse(today + 'T00:00:00Z');
  const first = mondayOf(ymd(t0 - 21 * 864e5)), weeks = Array.from({ length: 12 }, (_, i) => ymd(Date.parse(first + 'T00:00:00Z') + i * 7 * 864e5));
  const maps = await Promise.all(weeks.map((m) => readWeek(kv, m))), since = ymd(t0 - 45 * 864e5);
  const people = mgr ? staff : staff.filter((x) => x.id === me.id), ids = new Set(people.map((x) => x.id));
  const roster = {}; weeks.forEach((m, i) => { const o = {}; for (const [k, v] of Object.entries(maps[i])) if (ids.has(k.startsWith('D|') ? k.split('|')[1] : k.split('|')[0])) o[k] = v; roster[m] = o; });
  let att = [], leaves = [];
  const toRow = (r, type, own) => { const q = r.key.split('/'), id = own ? q[1] : q[2], date = own ? q[2] : q[1], v = r.value; return { type, id, date, time: q[3].slice(0, 2) + ':' + q[3].slice(2), d: Number(q[4]), ...(v && typeof v === 'object' && v.lat != null ? { lat: v.lat, lng: v.lng } : {}) }; };
  if (mgr) {
    const [a, o, x, lv] = await Promise.all([rangeRows(kv, 'att/' + since, 'att/\uffff', 6000), rangeRows(kv, 'ato/' + since, 'ato/\uffff', 6000), rangeRows(kv, 'atx/' + since, 'atx/\uffff', 2000), rangeRows(kv, 'lvreq/', 'lvreq/\uffff', 800)]);
    att = [...a.map((r) => toRow(r, 'in', false)), ...o.map((r) => toRow(r, 'out', false)), ...x.map((r) => toRow(r, 'blocked', false))]; leaves = lv.map((r) => r.value).filter(Boolean);
  } else {
    const id = me.id, [a, o, lv] = await Promise.all([rangeRows(kv, `attp/${id}/${since}`, `attp/${id}/\uffff`, 400), rangeRows(kv, `atop/${id}/${since}`, `atop/${id}/\uffff`, 400), rangeRows(kv, `lvreq/${id}/`, `lvreq/${id}/\uffff`, 100)]);
    att = [...a.map((r) => toRow(r, 'in', true)), ...o.map((r) => toRow(r, 'out', true))]; leaves = lv.map((r) => r.value).filter(Boolean);
  }
  att.sort((x, y) => (y.date + y.time).localeCompare(x.date + x.time));
  return { app: 'MediRoster backup', generated: stamp(tz, at), today, scope: mgr ? 'all' : 'me', by: me.name, depts: cfg.depts, tpl: cfg.tpl, zone: cfg.zone, staff: people.map((x) => ({ id: x.id, name: x.name, role: x.role, dept: x.dept || '', designation: x.designation || '', email: mgr ? x.email || '' : '' })), weeks, roster, leaves, att };
}
function buildBackupHtml(b) {
  const tplBy = new Map(b.tpl.map((t) => [t.id, t])), nm = new Map(b.staff.map((x) => [x.id, x]));
  const dn = (d) => new Date(d + 'T00:00:00Z').toLocaleDateString('en-GB', { weekday: 'short', day: 'numeric', month: 'short', timeZone: 'UTC' });
  const cell = (list, dm = {}) => asList(list).map((id) => id === 'LEAVE' ? '<span class="lv">Leave</span>' : tplBy.get(id) ? `<span class="sh" style="background:${hesc(tplBy.get(id).color)}">${hesc(tplBy.get(id).name)}<small>${hesc(tplBy.get(id).start)}-${hesc(tplBy.get(id).end)}${dm[id] ? ' &rarr; ' + hesc(dm[id]) : ''}</small></span>` : '').join('');
  const thisMon = mondayOf(b.today), groups = [...b.depts]; if (b.staff.some((x) => !b.depts.includes(x.dept))) groups.push('');
  const week = (mon) => {
    const days = Array.from({ length: 7 }, (_, i) => ymd(Date.parse(mon + 'T00:00:00Z') + i * 864e5)), map = b.roster[mon] || {};
    let h = `<h3 ${mon === thisMon ? 'id="thisweek"' : ''}>Week of ${dn(mon)}${mon === thisMon ? ' (this week)' : ''}</h3><div class="wrap"><table><thead><tr><th>Staff</th>${days.map((d) => `<th class="${d === b.today ? 'tod' : ''}">${dn(d)}</th>`).join('')}</tr></thead><tbody>`;
    for (const g of groups) {
      const rows = b.staff.filter((x) => (g ? x.dept === g : !b.depts.includes(x.dept)) && x.role !== 'master'); if (!rows.length) continue;
      h += `<tr class="dept"><td colspan="8">${hesc(g || 'Unassigned')}</td></tr>` + rows.map((x) => `<tr><td class="nm">${hesc(x.name)}<small>${hesc(x.id)}</small></td>${days.map((d) => `<td>${cell(map[x.id + '|' + d], map['D|' + x.id + '|' + d])}</td>`).join('')}</tr>`).join('');
    }
    return h + '</tbody></table></div>';
  };
  const leaveRows = b.leaves.slice().sort((x, y) => String(y.from).localeCompare(String(x.from))).map((r) => `<tr><td>${hesc((nm.get(r.sid) || {}).name || r.sid)}</td><td>${hesc(r.from)}</td><td>${hesc(r.to)}</td><td>${hesc(r.days)}</td><td>${hesc(r.status)}</td><td>${hesc(r.reason)}</td></tr>`).join('');
  const attRows = b.att.slice(0, 3000).map((r) => `<tr><td>${hesc(r.date)}</td><td>${hesc((nm.get(r.id) || {}).name || r.id)}</td><td>${r.type === 'in' ? 'Clock in' : r.type === 'out' ? 'Clock out' : 'Blocked (outside zone)'}</td><td>${hesc(r.time)}</td><td>${r.d} m</td><td>${r.lat != null ? `<a href="https://www.google.com/maps?q=${hesc(r.lat)},${hesc(r.lng)}">map</a>` : ''}</td></tr>`).join('');
  const json = JSON.stringify(b).replace(/</g, '\\u003c');
  return `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>MediRoster backup ${hesc(b.today)}</title><style>
body{font-family:system-ui,Segoe UI,Arial,sans-serif;margin:0;padding:16px;color:#0f172a;background:#fff;font-size:14px}h1{font-size:22px;margin:0 0 4px}h2{margin:28px 0 8px;border-bottom:2px solid #0f172a;padding-bottom:4px}h3{margin:18px 0 6px;font-size:15px}.wrap{overflow-x:auto}table{border-collapse:collapse;width:100%}th,td{border:1px solid #cbd5e1;padding:4px 6px;vertical-align:top;text-align:left}th{background:#f1f5f9;font-size:12px}th.tod{background:#dbeafe}.dept td{background:#e2e8f0;font-weight:700;font-size:12px}.nm small{display:block;color:#64748b;font-size:11px}.sh{display:block;color:#fff;border-radius:5px;padding:2px 5px;margin:1px 0;font-size:12px;font-weight:600}.sh small{display:block;font-weight:400;font-size:10px}.lv{display:block;background:#fde68a;color:#78350f;border-radius:5px;padding:2px 5px;font-size:12px;font-weight:600}.note{background:#fef9c3;border:1px solid #fde047;padding:8px 10px;border-radius:6px;margin:10px 0}nav a{margin-right:12px}@media print{nav{display:none}body{padding:0}h3{page-break-after:avoid}table{page-break-inside:auto}tr{page-break-inside:avoid}}
</style></head><body><h1>MediRoster ${b.scope === 'all' ? 'backup' : 'my shifts'}</h1><div>${hesc((b.zone || {}).name)} &middot; created ${hesc(b.generated)} by ${hesc(b.by)}</div>
<div class="note">This is a saved copy. It works without internet and can be printed. It never contains passwords. Changes made after the time above are not shown.</div>
<nav><a href="#thisweek">This week</a><a href="#staff">Staff</a><a href="#shifts">Shifts</a><a href="#leave">Leave</a><a href="#att">Attendance</a></nav>
<h2>Roster</h2>${b.weeks.map(week).join('')}
<h2 id="staff">Staff list</h2><div class="wrap"><table><thead><tr><th>Name</th><th>ID</th><th>Role</th><th>Department</th><th>Designation</th>${b.scope === 'all' ? '<th>Email</th>' : ''}</tr></thead><tbody>${b.staff.map((x) => `<tr><td>${hesc(x.name)}</td><td>${hesc(x.id)}</td><td>${hesc(x.role)}</td><td>${hesc(x.dept)}</td><td>${hesc(x.designation)}</td>${b.scope === 'all' ? `<td>${hesc(x.email)}</td>` : ''}</tr>`).join('')}</tbody></table></div>
<h2 id="shifts">Shift templates and hospital zone</h2><div class="wrap"><table><thead><tr><th>Shift</th><th>Start</th><th>End</th></tr></thead><tbody>${b.tpl.map((t) => `<tr><td>${hesc(t.name)}</td><td>${hesc(t.start)}</td><td>${hesc(t.end)}</td></tr>`).join('')}</tbody></table></div><p>Zone: ${hesc((b.zone || {}).name)}, latitude ${hesc((b.zone || {}).lat)}, longitude ${hesc((b.zone || {}).lng)}, radius ${hesc((b.zone || {}).radius)} m</p>
<h2 id="leave">Leave requests</h2><div class="wrap"><table><thead><tr><th>Staff</th><th>From</th><th>To</th><th>Days</th><th>Status</th><th>Reason</th></tr></thead><tbody>${leaveRows || '<tr><td colspan="6">None</td></tr>'}</tbody></table></div>
<h2 id="att">Attendance (last 45 days)</h2><div class="wrap"><table><thead><tr><th>Date</th><th>Staff</th><th>Action</th><th>Time</th><th>Distance</th><th>Location</th></tr></thead><tbody>${attRows || '<tr><td colspan="6">None</td></tr>'}</tbody></table></div>
<script type="application/json" id="mediroster-data">${json}</script></body></html>`;
}
async function sendBackupEmail({ kv, env, cfg, staff, tz, send, at = new Date() }) {
  const master = staff.find((x) => x.role === 'master'), to = cfg.backupTo || (master && master.email);
  const date = stamp0(tz, at);
  let out;
  if (!to) out = { ok: false, status: 'no email address on the Master Admin account', to: '' };
  else {
    const b = await collectBackup(kv, cfg, staff, master, tz, at), html = buildBackupHtml(b);
    const r = await send(env, to, 'MediRoster daily backup ' + b.today, 'The attached file is a saved copy of all staff, shifts, the roster, leave and attendance. Open it in any browser, even without internet. If the MediRoster website is ever unavailable, use this file.', [{ name: `MediRoster-backup-${b.today}.html`, type: 'text/html', data: html }]);
    out = { ...r, to, date: b.today };
  }
  await kv.set('backup/last', { t: Date.now(), ok: !!out.ok, status: String(out.status), to: out.to, date: out.date || date });
  return out;
}
const stamp0 = (tz, at) => { const w = wall(at, tz); return ymd(Date.UTC(w.y, w.m - 1, w.d)); };
const normName = (x) => String(x || '').toLowerCase().replace(/\b(dr|mr|mrs|ms|prof)\b\.?/g, ' ').replace(/[^a-z0-9 ]/g, ' ').replace(/\s+/g, ' ').trim();

/* ---------- understanding dates and names in the manager's own words (the server works these out, so the AI does not have to guess) ---------- */
const MON_RE = '(january|february|march|april|may|june|july|august|september|october|november|december|jan|feb|mar|apr|jun|jul|aug|sept|sep|oct|nov|dec)';
const monthNo = (w) => ['jan', 'feb', 'mar', 'apr', 'may', 'jun', 'jul', 'aug', 'sep', 'oct', 'nov', 'dec'].indexOf(w.slice(0, 3)) + 1;
function dateHints(msg, today) {
  const t = ' ' + String(msg).toLowerCase().replace(/[,.;]/g, ' ') + ' ', [Y, M, D] = today.split('-').map(Number), pad = (n) => String(n).padStart(2, '0');
  const dim = (y, m) => new Date(Date.UTC(y, m, 0)).getUTCDate(), ranges = [], dates = [], seen = new Set();
  const wd = (d) => DAYS[new Date(d + 'T00:00:00Z').getUTCDay()], nice = (d) => wd(d) + ' ' + Number(d.slice(8)) + ' ' + ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'][Number(d.slice(5, 7)) - 1] + ' ' + d.slice(0, 4);
  const addDate = (mm, dd, y, phrase) => { if (mm < 1 || dd < 1 || dd > dim(2024, mm)) return; const yy = y ? +y : (mm < M ? Y + 1 : Y); dates.push({ phrase: phrase.trim(), date: `${yy}-${pad(mm)}-${pad(dd)}` }); };
  const addRange = (from, to, phrase) => { if (to < from || seen.has(from + to)) return; seen.add(from + to); ranges.push({ from, to, phrase: phrase.trim() }); };
  let rest = t;
  rest = rest.replace(new RegExp('\\b(\\d{1,2})(?:st|nd|rd|th)?\\s+(?:of\\s+)?' + MON_RE + '\\b(?:\\s+(\\d{4}))?', 'g'), (m0, d, mon, y) => { addDate(monthNo(mon), +d, y, m0); return ' '; });
  rest = rest.replace(new RegExp('\\b' + MON_RE + '\\s+(\\d{1,2})(?:st|nd|rd|th)?(?!\\d)', 'g'), (m0, mon, d) => { addDate(monthNo(mon), +d, null, m0); return ' '; });
  for (const m of rest.matchAll(new RegExp('(?:\\b(whole|entire|full|all of|complete|for|in|during|throughout|of|month of|from)\\s+)?(?:the\\s+)?' + MON_RE + '\\b(?:\\s+(\\d{4}))?', 'g'))) {
    const mon = m[2], y = m[3]; if (mon === 'may' && !m[1] && !y) continue;
    const mm = monthNo(mon), yy = y ? +y : (mm < M ? Y + 1 : Y);
    addRange(`${yy}-${pad(mm)}-01`, `${yy}-${pad(mm)}-${pad(dim(yy, mm))}`, m[0]);
  }
  const eom = `${Y}-${pad(M)}-${pad(dim(Y, M))}`, tomorrow = ymd(Date.parse(today) + 864e5), nm = M === 12 ? [Y + 1, 1] : [Y, M + 1];
  if (/\bnext month\b/.test(t)) addRange(`${nm[0]}-${pad(nm[1])}-01`, `${nm[0]}-${pad(nm[1])}-${pad(dim(nm[0], nm[1]))}`, 'next month');
  else if (/\b(whole|entire|full|complete|all of|rest of)\s+(the\s+)?(this\s+)?month\b|\bthis month\b|\bfor the month\b/.test(t)) {
    if (/\b(whole|entire|full|complete|all of)\s+(the\s+)?(this\s+)?month\b|\bfor the month\b/.test(t)) addRange(`${Y}-${pad(M)}-01`, eom, 'whole month');
    else if (tomorrow <= eom) addRange(tomorrow, eom, 'rest of this month');
  } else if (/\b(remaining days|end of the month|end of this month)\b/.test(t) && tomorrow <= eom) addRange(tomorrow, eom, 'rest of this month');
  const soft = /\b(week|weeks|weekend|weekends|except|excluding|apart|till|until|between|first|last|second|third|half|alternate)\b/.test(t) || dates.length > 0;
  const lines = [...ranges.map((r) => `"${r.phrase}" = ${r.from} to ${r.to} (${nice(r.from)} to ${nice(r.to)})`), ...dates.map((d) => `"${d.phrase}" = ${d.date} (${nice(d.date)})`)];
  return { ranges, dates, soft, text: lines.join('; ') };
}
// only when the request is just "a whole month": make sure the planned dates really cover all of it
function applyDateHints(items, hint) {
  if (hint.soft || hint.ranges.length !== 1) return null;
  const r = hint.ranges[0]; let changed = false;
  for (const o of items) { if (!o || typeof o !== 'object') continue; const f = clean(o.from, 10); if (f >= r.from && f <= r.to) { if (o.from !== r.from || o.to !== r.to) changed = true; o.from = r.from; o.to = r.to; } }
  return changed ? r : null;
}
const lev = (a, b) => { const d = Array.from({ length: a.length + 1 }, (_, i) => [i, ...Array(b.length).fill(0)]); for (let j = 1; j <= b.length; j++) d[0][j] = j; for (let i = 1; i <= a.length; i++) for (let j = 1; j <= b.length; j++) d[i][j] = Math.min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1)); return d[a.length][b.length]; };
// exact (any case) or one clearly closest name, so typos still work: "emergancy" = EMERGENCY, "nite shift" = NIGHT
function matchName(names, raw) {
  const q = normName(raw); if (!q) return null;
  const ex = names.find((n) => normName(n) === q) || names.find((n) => q.split(' ').includes(normName(n))); if (ex) return ex;
  const pre = (x, y) => { let i = 0; while (i < x.length && i < y.length && x[i] === y[i]) i++; return i; };
  const sc = names.map((n) => { const nn = normName(n); return { n, d: lev(q, nn), pre: pre(q, nn) }; }).sort((a, b) => a.d - b.d), lim = q.length <= 4 ? 1 : 2;
  return sc.length && (sc[0].d <= lim || (sc[0].pre >= 2 && sc[0].d <= 3)) && (!sc[1] || sc[1].d > sc[0].d) ? sc[0].n : null;
}
const NAME_STOP = new Set('the for and shift shifts night morning evening whole week next this from till until all give assign make put set clear remove add day days off month please everyone staff dept department leave not with that also only weekdays weekend weekends today tomorrow yesterday monday tuesday wednesday thursday friday saturday sunday mon tue wed thu fri sat sun january february march april may june july august september october november december jan feb mar apr jun jul aug sep oct nov dec his her their them yes you can are was will would could should rest other every each both than then into onto after before over under about same plus too very much more less like need want would does did has have had get got let one two three four five six seven eight nine ten who whom which what when where why how any some none'.split(' '));
// finds staff whose name is close to a word in the request (typos, nicknames, different spellings, e.g. "ragini" = "ragni")
function nameHints(msg, staff, cfg) {
  const stop = new Set([...NAME_STOP, ...cfg.tpl.flatMap((t) => normName(t.name).split(' ')), ...cfg.depts.flatMap((d) => normName(d).split(' '))]);
  const toks = [...new Set(normName(msg).split(' ').filter((w) => w.length >= 3 && !/^\d/.test(w) && !stop.has(w)))].slice(0, 40), found = [];
  for (const tk of toks) {
    const scored = [];
    for (const s of staff) {
      let best = 99;
      for (const w of normName(s.name).split(' ')) { if (w.length < 3) continue; const d = lev(tk, w), lim = Math.min(w.length, tk.length) <= 4 ? 1 : Math.min(w.length, tk.length) <= 7 ? 2 : 3; if (d <= lim && tk[0] === w[0] && d < best) best = d; }
      if (best < 99) scored.push({ s, best });
    }
    if (!scored.length) continue;
    scored.sort((a, b) => a.best - b.best);
    found.push({ tk, matches: scored.filter((x) => x.best === scored[0].best).slice(0, 4).map((x) => x.s), exact: scored[0].best === 0 });
  }
  const text = found.map((h) => h.matches.length === 1 ? `"${h.tk}" = ${h.matches[0].name} (${h.matches[0].id})${h.exact ? '' : ' [spelling differs but this is the same person]'}` : `"${h.tk}" could be: ${h.matches.map((x) => x.name + ' (' + x.id + ')').join(' or ')} [ask which one]`).join('\n');
  return { found, text, people: found.flatMap((h) => h.matches) };
}
// words in the request that are close to a department or shift name ("emergancy", "nite", "morn")
function termHints(msg, items, kind) {
  const toks = [...new Set(normName(msg).split(' ').filter((w) => w.length >= 3 && !/^\d/.test(w)))].slice(0, 40), out = [];
  for (const it of items) for (const w of normName(it).split(' ').filter((x) => x.length >= 3)) for (const tk of toks) {
    if (tk === w) continue;
    const d = lev(tk, w), lim = Math.min(w.length, tk.length) <= 4 ? 1 : 2;
    if ((d <= lim && tk[0] === w[0]) || (tk.length >= 3 && w.startsWith(tk))) out.push(`"${tk}" = ${it} (${kind})`);
  }
  return [...new Set(out)].join('\n');
}
// who works where, who is on leave and who is free, for the next days (lets the assistant answer questions and find people to cover)
async function rosterDigest(kv, cfg, staff, today, days = 8) {
  const t0 = Date.parse(today + 'T00:00:00Z'), dates = Array.from({ length: days }, (_, i) => ymd(t0 + i * 864e5));
  const roster = Object.assign({}, ...(await Promise.all([...new Set(dates.map(mondayOf))].map((m) => readWeek(kv, m)))));
  const tplBy = new Map(cfg.tpl.map((t) => [t.id, t])), people = staff.filter((x) => x.role !== 'master'), lines = [];
  const fmtMap = (m) => [...m].map(([d, n]) => `${d}[${n.join(', ')}]`).join(' ') || 'nobody';
  for (const d of dates) {
    const work = new Map(cfg.tpl.map((t) => [t.id, new Map()])), leave = [], free = new Map();
    for (const x of people) {
      const list = asList(roster[x.id + '|' + d]);
      if (list.includes('LEAVE')) { leave.push(x.name); continue; }
      const real = list.filter((t) => tplBy.has(t)), dm = roster['D|' + x.id + '|' + d] || {};
      if (!real.length) { if (!free.has(x.dept)) free.set(x.dept, []); free.get(x.dept).push(x.name); continue; }
      for (const tid of real) { const dept = dm[tid] || x.dept, g = work.get(tid); if (!g.has(dept)) g.set(dept, []); g.get(dept).push(x.name + (dm[tid] ? ' (from ' + x.dept + ')' : '')); }
    }
    lines.push(`${DAYS[new Date(d + 'T00:00:00Z').getUTCDay()]} ${d}: ` + cfg.tpl.map((t) => `${t.name}: ${fmtMap(work.get(t.id))}`).join(' | ') + (leave.length ? ` | LEAVE: ${leave.join(', ')}` : '') + ` | FREE (no shift): ${fmtMap(free)}`);
  }
  return lines.join('\n').slice(0, 7000);
}
function expandOps(ops, cfg, staff) {
  const changes = [], problems = [], tplBy = new Map();
  cfg.tpl.forEach((t) => { tplBy.set(t.name.toLowerCase(), t.id); tplBy.set(t.start + '-' + t.end, t.id); });
  const byId = new Map(staff.map((s) => [s.id, s]));
  for (const op of ops) {
    const from = clean(op.from, 10), to = clean(op.to || op.from, 10), mode = ['set', 'add', 'remove', 'clear'].includes(op.mode) ? op.mode : 'set';
    if (!validDate(from) || !validDate(to) || to < from) { problems.push('The dates in that request were not clear.'); continue; }
    const span = (Date.parse(to) - Date.parse(from)) / 864e5 + 1;
    if (span > 62) { problems.push('That covers more than 62 days. Please ask for a shorter period.'); continue; }
    const tids = []; let bad = false;
    for (const nme of Array.isArray(op.shifts) ? op.shifts : []) { const real = matchName(cfg.tpl.map((t) => t.name), nme), id = real ? tplBy.get(real.toLowerCase()) : tplBy.get(String(nme).trim().toLowerCase()); if (id) tids.push(id); else { problems.push('Unknown shift "' + clean(nme, 30) + '".'); bad = true; } }
    if (bad || (mode !== 'clear' && !tids.length)) { if (!bad) problems.push('No shift was named.'); continue; }
    let who = [];
    if (op.all === true) who = staff.filter((s) => s.role !== 'master');
    else if (op.dept) { const dn = matchName(cfg.depts, op.dept); if (!dn) { problems.push('Unknown department "' + clean(op.dept, 30) + '".'); continue; } who = staff.filter((s) => s.dept === dn && s.role !== 'master'); }
    else who = (Array.isArray(op.ids) ? op.ids : []).map((i) => byId.get(String(i))).filter(Boolean);
    if (!who.length) { problems.push('No matching staff member was found.'); continue; }
    let workDept = ''; if (op.workDept && mode !== 'clear' && mode !== 'remove') { workDept = matchName(cfg.depts, op.workDept) || ''; if (!workDept) { problems.push('Unknown department "' + clean(op.workDept, 30) + '".'); continue; } }
    const wd = Array.isArray(op.weekdays) && op.weekdays.length ? new Set(op.weekdays.map((d) => String(d).slice(0, 3).toLowerCase())) : null;
    for (let i = 0; i < span; i++) {
      const dt = ymd(Date.parse(from) + i * 864e5); if (wd && !wd.has(DAYS[new Date(dt + 'T00:00:00Z').getUTCDay()])) continue;
      for (const s of who) changes.push({ sid: s.id, dt, tids: mode === 'clear' ? [] : tids, mode: mode === 'clear' ? 'set' : mode, ...(workDept ? { workDept } : {}) });
    }
  }
  if (changes.length > 3000) return { changes: [], problems: ['That would change more than 3000 days at once. Please narrow it down.'] };
  return { changes, problems };
}

/* ---------- the server entry point used by the app ---------- */
export async function handle({ kv, env, origin, send = sendMail, defer }, body) {
  const tz = zoneOf(env);
  try {
    const { action, payload: p = {}, token } = body || {};
    if (!env.MASTER_PASSCODE) fail(500, 'The server is missing the MASTER_PASSCODE setting.');
    PEPPER = (env.SESSION_SECRET || '') + '|' + env.MASTER_PASSCODE;
    let [staff, cfg] = await Promise.all([kv.get('staff'), kv.get('cfg')]);
    if (!cfg) { cfg = defaultCfg(); await kv.set('cfg', cfg); }
    if (origin && !goodUrl(env.SITE_URL) && cfg.site !== origin) { cfg.site = origin; await kv.set('cfg', cfg); }
    if (!staff) { staff = [masterRec()]; await kv.set('staff', staff); }
    const mi = staff.findIndex((s) => s.id === MASTER_ID);
    if (mi < 0) { staff.unshift(masterRec()); await kv.set('staff', staff); }
    else { const m = staff[mi], fixed = masterRec(m); if (JSON.stringify(m) !== JSON.stringify(fixed)) { staff[mi] = fixed; await kv.set('staff', staff); } }
    staff.forEach((s) => { if (s.id !== MASTER_ID && s.role === 'master') s.role = 'admin'; });
    const byId = new Map(staff.map((s) => [s.id, s]));
    const log = (who, msg) => addLog(kv, 'logs', who, msg, tz);
    const renew = {}; const ok = (b) => ({ status: 200, body: renew.tok ? { ...b, renew: renew.tok } : b });
    const site = () => goodUrl(env.SITE_URL) || goodUrl(origin);

    /* ---- what each person is allowed to see ---- */
    async function state(me, week, dept) {
      const mgr = me.role !== 'worker', today = todayIn(tz);
      const mon = validDate(week) ? mondayOf(week) : mondayOf(today);
      const d = (dept === 'ALL' || (mgr && !dept)) ? '' : mgr ? clean(dept, 60) : (cfg.depts.includes(dept) ? dept : me.dept);
      const ids = d ? new Set(staff.filter((s) => s.dept === d).map((s) => s.id)) : null;
      let roster = await readWeek(kv, mon);
      const keyId = (k) => (k.startsWith('D|') ? k.split('|')[1] : k.split('|')[0]), guestOf = new Set();
      if (ids) {
        for (const k of Object.keys(roster)) if (k.startsWith('D|') && Object.values(roster[k]).includes(d) && !ids.has(keyId(k))) guestOf.add(keyId(k));
        Object.keys(roster).forEach((k) => { if (!ids.has(keyId(k)) && !guestOf.has(keyId(k))) delete roster[k]; });
      }
      Object.keys(roster).forEach((k) => { if (!k.startsWith('D|')) roster[k] = asList(roster[k]); });
      const cur = mondayOf(today);
      const own = await Promise.all([-7, 0, 7, 14].map((o) => kv.get('roster/' + ymd(Date.parse(cur + 'T00:00:00Z') + o * 864e5) + '/' + shardOf(me.id))));
      own.filter(Boolean).forEach((b) => Object.keys(b).forEach((k) => { if (k.startsWith(me.id + '|')) roster[k] = asList(b[k]); else if (k.startsWith('D|' + me.id + '|')) roster[k] = b[k]; }));
      const list = mgr || !ids ? staff : staff.filter((s) => s.id === me.id || ids.has(s.id) || guestOf.has(s.id));
      const out = {
        me: me.id, today, week: mon, dept: d || '', depts: cfg.depts, tpl: cfg.tpl, zone: cfg.zone, roster,
        staff: list.map((s) => ({ id: s.id, name: s.name, role: s.role, designation: s.designation || '', dept: s.dept, ...(mgr ? { email: s.email || '' } : {}), ...(s.buzzer ? { buzzer: true } : {}) })),
      };
      if (mgr) {
        out.ai = !!(env.AI_API_KEY || env.GEMINI_API_KEY || env.AI);
        out.aiVision = !!(env.AI_API_KEY || env.GEMINI_API_KEY);
        out.leavePending = (await kv.list('lvpend/')).filter((k) => { const sid = k.split('/')[1], t = byId.get(sid); return t && t.id !== me.id && (me.role === 'master' || t.role === 'worker'); }).length;
        out.att = (await listAtt(kv, 'att/' + today + '/', byId)).slice(0, 500);
        out.pending = (await kv.list('pend/')).map((k) => k.slice(5)).filter((id) => byId.has(id)).map((id) => ({ id, name: byId.get(id).name }));
        await Promise.all(out.pending.map(async (x) => { const a = await kv.get('acct/' + x.id); x.resetAt = a && a.resetAt; }));
      } else out.att = await listOwnAtt(kv, me.id, byId);
      if (me.role === 'master') {
        const [lg, ml] = await Promise.all([kv.get('logs'), kv.get('maillog')]);
        out.logs = [...(lg || []), ...(ml || [])].sort((a, b) => b.ts - a.ts).slice(0, 300);
        out.mailLog = (ml || []).slice(0, 5);
      }
      return out;
    }

    const newAccount = async (rec, pw) => {
      await kv.set('acct/' + rec.id, { pass: await hashPass(pw), temp: pw, setup: true, reset: false });
    };
    const nextId = (role, taken) => {
      const pre = role === 'admin' ? 'A' : 'W', re = new RegExp('^EMP-2026-' + pre + '(\\d+)$'); let n = 0;
      staff.concat(taken || []).forEach((s) => { const x = re.exec(s.id); if (x) n = Math.max(n, +x[1]); });
      return 'EMP-2026-' + pre + String(n + 1).padStart(2, '0');
    };
    const checkStaffInput = (r) => {
      const name = clean(r.name, 80), email = clean(r.email, 200).toLowerCase(), role = r.role;
      if (!name) return 'Enter the full name.';
      if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return 'Enter a valid email address.';
      if (!['admin', 'worker'].includes(role)) return 'Choose Admin or Worker.';
      return '';
    };

    /* ---- actions that work before signing in ---- */
    if (action === 'login') {
      const id = clean(p.id, 40).toUpperCase(), pw = String(p.pass || '').slice(0, 100), s = byId.get(id);
      if (!s) fail(401, 'Invalid Staff ID or passcode.');
      const a = (await kv.get('acct/' + id)) || (s.role === 'master' ? {} : null);
      if (!a) fail(401, 'Invalid Staff ID or passcode.');
      if ((a.until || 0) > Date.now()) fail(429, 'Too many failed attempts. Please try again in 15 minutes.');
      if (a.reset) fail(403, 'Your reset request is awaiting approval. You cannot log in until a System Admin or Master Admin approves it.');
      const good = s.role === 'master' ? await safeEq(pw, env.MASTER_PASSCODE) : !!a.pass && (await verifyPass(pw, a.pass));
      if (!good) { a.n = (a.n || 0) + 1; if (a.n >= 5) { a.until = Date.now() + 15 * 60e3; a.n = 0; } await kv.set('acct/' + id, a); fail(401, 'Invalid Staff ID or passcode.'); }
      if (a.n || a.until) { a.n = 0; a.until = 0; await kv.set('acct/' + id, a); }
      if (a.setup) return ok({ needsSetup: true, id: s.id, name: s.name });
      return ok({ token: await sign(env, s.id), state: await state(s, p.week, p.dept) });
    }
    if (action === 'setup') {
      const id = clean(p.id, 40).toUpperCase(), s = byId.get(id), a = s && (await kv.get('acct/' + id));
      if (a && (a.until || 0) > Date.now()) fail(429, 'Too many failed attempts. Please try again in 15 minutes.');
      if (!a || !a.setup || !a.pass || !(await verifyPass(String(p.temp || ''), a.pass))) {
        if (a) { a.n = (a.n || 0) + 1; if (a.n >= 5) { a.until = Date.now() + 15 * 60e3; a.n = 0; } await kv.set('acct/' + id, a); }
        fail(401, 'Your temporary passcode is not valid. Please sign in again.');
      }
      if (!strong(p.newPass)) fail(400, 'Use at least 8 characters including letters and numbers.');
      if (await verifyPass(p.newPass, a.pass)) fail(400, 'Choose a passcode different from the temporary one.');
      a.pass = await hashPass(p.newPass); delete a.temp; a.setup = false; a.n = 0; a.until = 0;
      await kv.set('acct/' + id, a); await log(s.name, 'Completed account setup (new passcode set)');
      return ok({ token: await sign(env, s.id), state: await state(s, p.week, p.dept) });
    }
    if (action === 'forgot') {
      const id = clean(p.id, 40).toUpperCase(), s = byId.get(id);
      if (s && s.role === 'master') return ok({ master: true });
      const a = s && (await kv.get('acct/' + id));
      if (a && !a.reset) { a.reset = true; a.resetAt = stamp(tz); await kv.set('acct/' + id, a); await kv.set('pend/' + id, { at: Date.now() }); await log(s.name, 'Passcode reset requested (' + s.id + ')'); }
      return ok({ ok: true });
    }

    /* ---- everything below needs a valid session ---- */
    const sess = token ? await unsign(env, token) : null, me = sess && byId.get(sess.uid);
    if (!me) fail(401, 'Your session expired. Please sign in again.');
    if (me.role !== 'master') { const a = await kv.get('acct/' + me.id); if (!a || a.reset || a.setup) fail(401, 'Your session expired. Please sign in again.'); }
    if (sess.exp - Date.now() < 15 * 864e5) renew.tok = await sign(env, me.id); // keeps people signed in while they use the app
    const isMaster = me.role === 'master', isMgr = me.role !== 'worker';
    const needBuzz = () => { if (!(isMaster || me.buzzer)) fail(403, 'You do not have buzzer access.'); };
    const needMaster = () => { if (!isMaster) fail(403, 'Only the Master Admin can do that.'); };
    const needMgr = () => { if (!isMgr) fail(403, 'You do not have permission to do that.'); };
    const find = (id) => byId.get(clean(id, 40)) || fail(404, 'Staff member not found.');
    const reply = async (extra = {}) => ok({ ...extra, state: await state(me, p.week, p.dept) });
    const aiGate = async (uid) => {
      const k = 'ai/' + uid + '/' + new Date().toISOString().slice(0, 13), n = ((await kv.get(k)) || 0) + 1;
      if (n > 150) fail(429, 'The AI has been used a lot this hour. Please wait a little.');
      await kv.set(k, n);
    };
    const saveStaff = () => kv.set('staff', staff);
    const saveCfg = () => kv.set('cfg', cfg);
    const notify = (uids, obj, opts) => { const job = pushUsers(kv, env, uids, obj, { site: site(), ...opts }).catch(() => {}); return defer ? defer(job) : job; };
    const putMsg = async (room, from, text, media) => { const ts = Date.now(); await kv.set(`${chatKey(room, ts)}-${rhex(3)}`, { ts, from: from.id, name: from.name, role: from.role, text, ...(media ? { media } : {}) }); return ts; };
    const dmMark = (from, to, ts) => Promise.all([kv.set('dmidx/' + from.id + '/' + to.id, { ts }), kv.set('dmidx/' + to.id + '/' + from.id, { ts }), kv.set('dmnew/' + to.id + '/' + from.id, { ts })]);
    const chatRoom = () => {
      if (p.room !== 'dm') return { room: 'all' };
      const o = find(p.peer);
      if (o.id === me.id) fail(403, 'Choose someone else.');
      return { room: dmRoom(me.id, o.id), other: o };
    };

    switch (action) {
      case 'state': return reply();
      case 'logout': return ok({ ok: true });
      case 'assign': {
        needMgr(); const s = find(p.sid), dt = clean(p.dt, 10);
        if (!validDate(dt)) fail(400, 'Invalid date.');
        const want = [...new Set((Array.isArray(p.tids) ? p.tids : p.tid ? [p.tid] : []).map(String))].slice(0, 8);
        const chosen = cfg.tpl.filter((t) => want.includes(t.id)).sort((x, y) => x.start.localeCompare(y.start));
        if (chosen.length !== want.length) fail(400, 'Unknown shift.');
        const k = 'roster/' + mondayOf(dt) + '/' + shardOf(s.id), part = (await kv.get(k)) || {};
        if (asList(part[s.id + '|' + dt]).includes('LEAVE') && !isMaster) fail(403, 'This day is approved leave. Only the Master Admin can change it.');
        const dm = {};
        if (p.depts && typeof p.depts === 'object') for (const t of chosen) { const v = p.depts[t.id]; if (!v) continue; const real = matchName(cfg.depts, v); if (!real) fail(400, 'Unknown department.'); if (real !== s.dept) dm[t.id] = real; }
        if (chosen.length) part[s.id + '|' + dt] = chosen.map((t) => t.id); else delete part[s.id + '|' + dt];
        if (chosen.length && Object.keys(dm).length) part['D|' + s.id + '|' + dt] = dm; else delete part['D|' + s.id + '|' + dt];
        await kv.set(k, part);
        return ok({ ok: true });
      }
      case 'setDes': { needMaster(); const s = find(p.id); s.designation = clean(p.v, 60); await saveStaff(); await log(me.name, `Designation for ${s.name} set to "${s.designation || '(none)'}"`); return reply(); }
      case 'leaveApply': {
        if (isMaster) fail(400, 'The Master Admin marks days off directly instead of applying.');
        const from = clean(p.from, 10), to = clean(p.to || p.from, 10), today = todayIn(tz);
        if (!validDate(from) || !validDate(to) || to < from) fail(400, 'Choose valid dates.');
        if (from < today) fail(400, 'Leave must start today or later.');
        const span = (Date.parse(to) - Date.parse(from)) / 864e5 + 1;
        if (span > 31) fail(400, 'Please ask for 31 days or fewer at a time.');
        if ((await kv.list('lvpend/' + me.id + '/')).length >= 5) fail(400, 'You already have 5 requests waiting. Please wait for a decision.');
        const rid = 'r' + Date.now() + rint(100, 999), days = [...Array(span)].map((_, i) => ymd(Date.parse(from) + i * 864e5));
        await kv.set('lvreq/' + me.id + '/' + rid, { rid, sid: me.id, from, to, days, reason: clean(p.reason, 200), status: 'pending', createdAt: Date.now() });
        await kv.set('lvpend/' + me.id + '/' + rid, 1);
        await log(me.name, `Applied for leave ${from} to ${to}`);
        await notify(staff.filter((x) => x.id !== me.id && (x.role === 'master' || (x.role === 'admin' && me.role === 'worker'))).slice(0, 25).map((x) => x.id), { title: 'Leave request', body: me.name + ' applied for leave', url: '/', tag: 'leave-new' }, { ttl: 86400 });
        return ok({ ok: true });
      }
      case 'leaveList': {
        const mine = await Promise.all((await kv.list('lvreq/' + me.id + '/')).sort().reverse().slice(0, 20).map((k) => kv.get(k)));
        const out = { mine: mine.filter(Boolean), queue: [] };
        if (isMgr) {
          const keys = (await kv.list('lvpend/')).filter((k) => { const t = byId.get(k.split('/')[1]); return t && t.id !== me.id && (isMaster || t.role === 'worker'); }).slice(0, 100);
          const reqs = await Promise.all(keys.map((k) => kv.get('lvreq/' + k.slice(7))));
          out.queue = reqs.filter(Boolean).map((r) => ({ ...r, name: (byId.get(r.sid) || {}).name, dept: (byId.get(r.sid) || {}).dept, role: (byId.get(r.sid) || {}).role })).sort((a, b) => a.createdAt - b.createdAt);
        }
        return ok(out);
      }
      case 'leaveCancel': {
        const k = 'lvreq/' + me.id + '/' + clean(p.rid, 40), r = await kv.get(k);
        if (!r || r.status !== 'pending') fail(400, 'That request cannot be cancelled.');
        r.status = 'cancelled'; await kv.set(k, r); await kv.del('lvpend/' + me.id + '/' + r.rid); return ok({ ok: true });
      }
      case 'leaveDecide': {
        needMgr(); const t = find(p.sid), k = 'lvreq/' + t.id + '/' + clean(p.rid, 40), r = await kv.get(k);
        if (!r || r.status !== 'pending') fail(400, 'That request was already decided.');
        if (t.id === me.id || t.role === 'master') fail(403, 'You cannot decide your own leave.');
        if (!isMaster && t.role !== 'worker') fail(403, "Only the Master Admin can decide an Admin's leave.");
        const ok1 = new Set(r.days), days = [...new Set((Array.isArray(p.approve) ? p.approve : []).map(String))].filter((d) => ok1.has(d)).sort();
        if (days.length) await applyRows(kv, days.map((dt) => ({ sid: t.id, dt, after: ['LEAVE'] })));
        r.status = !days.length ? 'rejected' : days.length === r.days.length ? 'approved' : 'partial'; r.approvedDays = days; r.decidedBy = me.name; r.decidedAt = Date.now(); r.note = clean(p.note, 300);
        await kv.set(k, r); await kv.del('lvpend/' + t.id + '/' + r.rid);
        await log(me.name, `Leave for ${t.name} (${r.from} to ${r.to}): ${r.status}, ${days.length} of ${r.days.length} days approved`);
        const said = r.status === 'approved' ? `approved for all ${days.length} days` : r.status === 'partial' ? `partly approved (${days.length} of ${r.days.length} days: ${days.slice(0, 8).join(', ')}${days.length > 8 ? ' ...' : ''})` : 'not approved';
        const ts = await putMsg(dmRoom(me.id, t.id), me, clean(`Your leave request (${r.from} to ${r.to}) was ${said}.${r.note ? ' Message: ' + r.note : ''}`, 500)); await dmMark(me, t, ts);
        await notify([t.id], { title: 'Leave request ' + (r.status === 'approved' ? 'approved' : r.status === 'partial' ? 'partly approved' : 'not approved'), body: 'Open MediRoster for details', url: '/', tag: 'leave-' + r.rid }, { ttl: 86400, urgency: 'high' });
        return reply();
      }
      case 'markLeave': {
        needMaster(); const t = find(p.sid), from = clean(p.from, 10), to = clean(p.to || p.from, 10);
        if (!validDate(from) || !validDate(to) || to < from) fail(400, 'Choose valid dates.');
        const span = (Date.parse(to) - Date.parse(from)) / 864e5 + 1; if (span > 62) fail(400, 'Please use 62 days or fewer at a time.');
        const dates = [...Array(span)].map((_, i) => ymd(Date.parse(from) + i * 864e5));
        if (p.on === false) {
          const maps = {}; await Promise.all([...new Set(dates.map(mondayOf))].map(async (w) => { maps[w] = await readWeek(kv, w); }));
          await applyRows(kv, dates.filter((dt) => asList(maps[mondayOf(dt)][t.id + '|' + dt]).includes('LEAVE')).map((dt) => ({ sid: t.id, dt, after: [] })));
          await log(me.name, `Removed leave for ${t.name} (${from} to ${to})`);
        } else { await applyRows(kv, dates.map((dt) => ({ sid: t.id, dt, after: ['LEAVE'] }))); await log(me.name, `Marked ${t.name} on leave (${from} to ${to})`); }
        return reply();
      }
      case 'chatPing':
      case 'chatInit': {
        const [allLatest, nk, bz] = await Promise.all([latestAll(kv), kv.list('dmnew/' + me.id + '/'), kv.get('buzz/' + me.id)]);
        const unread = nk.map((k) => k.split('/')[2]).filter((i) => byId.has(i)).map((i) => ({ id: i, name: byId.get(i).name }));
        const out = { allLatest, unread, ...(bz && bz.ts > Date.now() - 300000 ? { buzz: bz } : {}) };
        if (action === 'chatInit') {
          out.peers = me.role === 'worker' ? staff.filter((x) => x.id !== me.id).slice(0, 300).map((x) => ({ id: x.id, name: x.name, role: x.role, designation: x.designation || '', dept: x.dept })) : [];
          out.dms = (await kv.list('dmidx/' + me.id + '/')).map((k) => k.split('/')[2]).filter((i) => byId.has(i)).slice(0, 100).map((i) => ({ id: i, name: byId.get(i).name, role: byId.get(i).role }));
        }
        return ok(out);
      }
      case 'chatFetch': {
        const { room, other } = chatRoom(), since = Math.max(0, Number(p.since) || 0);
        const [msgs] = await Promise.all([chatMsgs(kv, room, since, since ? 100 : 50), other ? kv.del('dmnew/' + me.id + '/' + other.id) : null]);
        return ok({ msgs });
      }
      case 'mediaChunk': {
        const { room } = chatRoom(), mid = String(p.mid || ''), i = Number(p.i), n = Number(p.n), data = p.data;
        if (!/^[a-z0-9]{12,24}$/.test(mid) || !Number.isInteger(i) || !Number.isInteger(n) || n < 1 || n > MEDIA_MAX_CHUNKS || i < 0 || i >= n) fail(400, 'That file could not be sent.');
        if (typeof data !== 'string' || !data.length || data.length > 640000) fail(400, 'That file could not be sent.');
        const mk = 'media/' + mid + '/m', old = await kv.get(mk);
        if (i === 0 && !old) {
          const kind = p.kind === 'video' ? 'video' : 'image', mime = String(p.mime || ''), size = Number(p.size);
          if (!MEDIA_OK[kind].includes(mime) || !(size > 0) || size > n * MEDIA_CHUNK || size <= (n - 1) * MEDIA_CHUNK) fail(400, 'That kind of file cannot be sent. Use a photo, or an MP4 / MOV video.');
          await kv.set(mk, { owner: me.id, room, kind, mime, size, n, ts: Date.now(), done: false });
        } else if (!old || old.owner !== me.id || old.room !== room || old.n !== n) fail(400, 'That file could not be sent.');
        await kv.set('media/' + mid + '/c/' + String(i).padStart(2, '0'), data);
        if (i === n - 1) { const m = old || (await kv.get(mk)); if (m) { m.done = true; await kv.set(mk, m); } }
        return ok({ ok: true });
      }
      case 'chatSend': {
        const text = clean(p.text, 500), { room, other } = chatRoom(); let media = null;
        if (p.media) {
          const mid = String(p.media.mid || ''), m = /^[a-z0-9]{12,24}$/.test(mid) ? await kv.get('media/' + mid + '/m') : null;
          if (!m || !m.done || m.owner !== me.id || m.room !== room) fail(400, 'That photo or video was not uploaded properly. Please try again.');
          media = { mid, kind: m.kind, mime: m.mime, size: m.size };
        }
        if (!text && !media) fail(400, 'Type a message first.');
        const lastK = 'chatlast/' + me.id, last = (await kv.get(lastK)) || 0;
        if (Date.now() - last < 500) fail(429, 'Slow down a little.');
        await kv.set(lastK, Date.now());
        const ts = await putMsg(room, me, text, media);
        if (other) {
          await dmMark(me, other, ts);
          const preview = text ? text.slice(0, 120) : media.kind === 'video' ? '🎥 Video' : '📷 Photo';
          await notify([other.id], { title: me.name, body: text && media ? (media.kind === 'video' ? '🎥 ' : '📷 ') + preview : preview, url: '/#dm=' + me.id, tag: 'dm-' + me.id }, { ttl: 86400, urgency: 'high' });
        }
        return ok({ ok: true, ts });
      }
      case 'chatDelete': {
        needMaster(); const k = String(p.k || ''); if (!k.startsWith('chat/all/')) fail(400, 'Only group messages can be deleted.');
        const old = await kv.get(k); if (old && old.media && old.media.mid && kv.delPrefix) await kv.delPrefix('media/' + old.media.mid + '/'); await kv.del(k); await log(me.name, 'Deleted a message from the everyone chat'); return ok({ ok: true });
      }
      case 'pushKey': return ok({ key: (await vapidKeys(kv)).pub });
      case 'pushSubscribe': {
        const sub = p.sub || {}, ep = String(sub.endpoint || ''), k = sub.keys || {};
        if (!/^https:\/\/[^\s]{10,500}$/.test(ep) || !/^[A-Za-z0-9_-]{80,100}$/.test(String(k.p256dh || '')) || !/^[A-Za-z0-9_-]{16,30}$/.test(String(k.auth || ''))) fail(400, 'That device could not be registered for notifications.');
        const h = (await sha(ep)).slice(0, 24), owner = await kv.get('pushep/' + h);
        if (owner && owner !== me.id) await kv.del('push/' + owner + '/' + h);
        await kv.set('push/' + me.id + '/' + h, { endpoint: ep, p256dh: k.p256dh, auth: k.auth, ts: Date.now() }); await kv.set('pushep/' + h, me.id);
        const mine = await kv.list('push/' + me.id + '/');
        if (mine.length > 5) { const subs = await Promise.all(mine.map(async (x) => ({ x, ts: ((await kv.get(x)) || {}).ts || 0 }))); subs.sort((a, b) => a.ts - b.ts); for (const o of subs.slice(0, mine.length - 5)) await kv.del(o.x); }
        return ok({ ok: true });
      }
      case 'pushUnsubscribe': {
        const ep = String(p.endpoint || ''), h = (await sha(ep)).slice(0, 24), owner = await kv.get('pushep/' + h);
        if (owner === me.id) { await kv.del('push/' + me.id + '/' + h); await kv.del('pushep/' + h); }
        return ok({ ok: true });
      }
      case 'pushTest': {
        if (!(await kv.list('push/' + me.id + '/')).length) fail(400, 'Notifications are not turned on for this device yet.');
        await pushUsers(kv, env, [me.id], { title: 'MediRoster notifications are on', body: 'You will get shift reminders and message alerts here.', url: '/', tag: 'test' }, { ttl: 300, site: site() }); return ok({ ok: true });
      }
      case 'setStaffDept': {
        needMaster(); const s = find(p.id), d = clean(p.dept, 60);
        if (!cfg.depts.includes(d)) fail(400, 'Choose one of your departments.');
        const old = s.dept; s.dept = d; await saveStaff(); await log(me.name, `Moved ${s.name} from ${old || '(none)'} to ${d}`); return reply();
      }
      case 'setRole': {
        needMaster(); const s = find(p.id);
        if (s.role === 'master' || !['admin', 'worker'].includes(p.r)) fail(400, 'That change is not allowed.');
        s.role = p.r; await saveStaff(); await log(me.name, `Changed ${s.name} to ${s.role}`); return reply();
      }
      case 'addStaff': {
        needMaster(); const bad = checkStaffInput(p); if (bad) fail(400, bad);
        const rec = { id: nextId(p.role), name: clean(p.name, 80), role: p.role, designation: clean(p.designation, 60), dept: cfg.depts.includes(p.dept) ? p.dept : (cfg.depts[0] || ''), email: clean(p.email, 200).toLowerCase() };
        const pw = tempPass(); staff.push(rec); await newAccount(rec, pw); await saveStaff();
        await log(me.name, `Added staff ${rec.name} (${rec.id}, ${rec.role})`);
        const r = await send(env, rec.email, 'Welcome to MediRoster', onboardText(site(), rec.id, pw));
        await addLog(kv, 'maillog', 'System', r.ok ? `📧 Automated email dispatched to: ${rec.email} for Account Onboarding.` : `⚠ Onboarding email to ${rec.email} failed (${r.status}). Share the temporary passcode manually (see Staff tab).`, tz, 100);
        return reply({ emailed: r.ok });
      }
      case 'bulkAdd': {
        needMaster(); const rows = Array.isArray(p.rows) ? p.rows.slice(0, 200) : [], added = [], skipped = [];
        for (const r of rows) {
          const bad = checkStaffInput(r); if (bad) { skipped.push(`${clean(r.name, 40) || '(blank)'}: ${bad}`); continue; }
          const rec = { id: nextId(r.role, added), name: clean(r.name, 80), role: r.role, designation: clean(r.designation, 60), dept: cfg.depts.includes(r.dept) ? r.dept : (cfg.depts[0] || ''), email: clean(r.email, 200).toLowerCase() };
          added.push(rec);
        }
        await Promise.all(added.map(async (rec) => { const pw = tempPass(); await newAccount(rec, pw); await kv.set('onb/' + rec.id, { at: Date.now() }); }));
        staff.push(...added); await saveStaff();
        await log(me.name, `Bulk-added ${added.length} staff (welcome emails queued)`);
        return reply({ added: added.length, skipped });
      }
      case 'delStaff': {
        needMaster(); const s = find(p.id);
        if (s.role === 'master') fail(400, 'The Master Admin cannot be removed.');
        staff = staff.filter((x) => x.id !== s.id); await saveStaff();
        await Promise.all([kv.del('acct/' + s.id), kv.del('pend/' + s.id), kv.del('onb/' + s.id)]);
        await log(me.name, `Removed staff ${s.name}`); return reply();
      }
      case 'addDept': { needMaster(); const n = clean(p.name, 60); if (!n || cfg.depts.includes(n)) fail(400, 'Enter a unique name.'); cfg.depts.push(n); await saveCfg(); await log(me.name, 'Created department ' + n); return reply(); }
      case 'delDept': { needMaster(); const n = clean(p.name, 60); cfg.depts = cfg.depts.filter((d) => d !== n); await saveCfg(); await log(me.name, 'Deleted department ' + n); return reply(); }
      case 'addTpl': {
        needMaster(); const name = clean(p.name, 40);
        if (!name || !/^\d{2}:\d{2}$/.test(p.start) || !/^\d{2}:\d{2}$/.test(p.end) || !/^#[0-9a-fA-F]{6}$/.test(p.color)) fail(400, 'Enter a name, start time and end time.');
        cfg.tpl.push({ id: 't' + Date.now(), name, start: p.start, end: p.end, color: p.color }); await saveCfg(); await log(me.name, 'Added shift template ' + name); return reply();
      }
      case 'delTpl': {
        needMaster(); const t = cfg.tpl.find((x) => x.id === p.id) || fail(404, 'Shift template not found.');
        cfg.tpl = cfg.tpl.filter((x) => x !== t); await saveCfg(); await log(me.name, 'Deleted shift template ' + t.name); return reply();
      }
      case 'saveZone': {
        needMaster(); const lat = Number(p.lat), lng = Number(p.lng), radius = parseInt(p.radius, 10);
        if (!(lat >= -90 && lat <= 90 && lng >= -180 && lng <= 180) || !(radius >= 10 && radius <= 5000)) fail(400, 'Enter valid coordinates and a radius of 10 to 5000 metres.');
        cfg.zone = { name: clean(p.name, 80) || 'Hospital', lat, lng, radius }; await saveCfg(); await log(me.name, 'Updated hospital zone'); return reply();
      }
      case 'approve': {
        needMgr(); const s = find(p.id), a = await kv.get('acct/' + s.id);
        if (s.role === 'master' || s.id === me.id || !a || !a.reset) fail(400, 'That request cannot be approved.');
        const pw = tempPass(); Object.assign(a, { pass: await hashPass(pw), temp: pw, setup: true, reset: false, n: 0, until: 0 }); delete a.resetAt;
        await kv.set('acct/' + s.id, a); await kv.del('pend/' + s.id);
        await log(me.name, `Approved passcode reset for ${s.name} (${s.id})`); return reply({ temp: pw });
      }
      case 'staffStatus': {
        needMgr(); const ids = (Array.isArray(p.ids) ? p.ids : []).slice(0, 60).map((x) => clean(x, 40)).filter((x) => byId.has(x)), out = {};
        await Promise.all(ids.map(async (id) => { const a = (await kv.get('acct/' + id)) || {}; out[id] = { setup: !!a.setup, reset: !!a.reset, ...(isMaster && a.setup && a.temp ? { temp: a.temp } : {}) }; }));
        return ok({ status: out });
      }
      case 'attDay': {
        needMgr(); const d = clean(p.date, 10); if (!validDate(d)) fail(400, 'Invalid date.');
        return ok({ rows: (await listAtt(kv, 'att/' + d + '/', byId)).slice(0, 2000) });
      }
      case 'clockIn': {
        const lat = Number(p.lat), lng = Number(p.lng);
        if (!Number.isFinite(lat) || !Number.isFinite(lng)) fail(400, 'Your location could not be read.');
        const d = Math.round(dist(lat, lng, cfg.zone.lat, cfg.zone.lng)), w = wall(new Date(), tz), date = ymd(Date.UTC(w.y, w.m - 1, w.d)), hhmm = String(w.h).padStart(2, '0') + String(w.mi).padStart(2, '0');
        if (d > cfg.zone.radius) {
          const sh = await onShiftNow(kv, cfg, me, w);
          if (sh) { // on shift but away from the hospital: tell the managers
            const lk = 'awaylast/' + me.id, last = (await kv.get(lk)) || 0;
            if (Date.now() - last > 120000) {
              await kv.set(lk, Date.now()); await kv.set(`atx/${date}/${me.id}/${hhmm}/${d}`, { lat: r5(lat), lng: r5(lng) });
              const far = d >= 1000 ? (d / 1000).toFixed(1) + ' km' : d + ' m';
              await log(me.name, `Tried to clock in ${far} away from the hospital zone during the ${sh.name} shift (${r5(lat)}, ${r5(lng)})`);
              await notify(staff.filter((x) => x.role !== 'worker' && x.id !== me.id).slice(0, 25).map((x) => x.id), { title: '⚠ Clock-in attempt away from hospital', body: `${me.name} tried to clock in ${far} away (${sh.name} shift)`, url: '/#attend', tag: 'away-' + me.id }, { ttl: 3600, urgency: 'high' });
            }
          }
          fail(403, `You are ${d} m from the hospital zone. Move within ${cfg.zone.radius} m to clock in.`);
        }
        if ((await openSession(kv, me.id, w)).open) fail(409, 'You are already clocked in. Clock out first.');
        const v = { lat: r5(lat), lng: r5(lng) };
        await Promise.all([kv.set(`attp/${me.id}/${date}/${hhmm}/${d}`, v), kv.set(`att/${date}/${me.id}/${hhmm}/${d}`, v)]);
        return reply();
      }
      case 'clockOut': {
        const lat = Number(p.lat), lng = Number(p.lng);
        if (!Number.isFinite(lat) || !Number.isFinite(lng)) fail(400, 'Your location could not be read.');
        const d = Math.round(dist(lat, lng, cfg.zone.lat, cfg.zone.lng)), w = wall(new Date(), tz), date = ymd(Date.UTC(w.y, w.m - 1, w.d)), hhmm = String(w.h).padStart(2, '0') + String(w.mi).padStart(2, '0');
        if (!(await openSession(kv, me.id, w)).open) fail(409, 'You are not clocked in right now.');
        const v = { lat: r5(lat), lng: r5(lng) };
        await Promise.all([kv.set(`atop/${me.id}/${date}/${hhmm}/${d}`, v), kv.set(`ato/${date}/${me.id}/${hhmm}/${d}`, v)]);
        return reply();
      }
      case 'attMonth': {
        const month = String(p.month || ''); if (!/^\d{4}-(0[1-9]|1[0-2])$/.test(month) || month < '2020-01') fail(400, 'Choose a month.');
        let list = [me]; if (isMgr) list = staff.filter((x) => x.role !== 'master' && (!p.dept || p.dept === 'ALL' || x.dept === p.dept));
        list = list.slice(0, 200);
        return ok(await monthSheet(kv, cfg, month, list, stamp0(tz, new Date()), !isMgr));
      }
      case 'backup': {
        const lk = 'bklast/' + me.id, last = (await kv.get(lk)) || 0; if (Date.now() - last < 4000) fail(429, 'Please wait a few seconds.');
        await kv.set(lk, Date.now());
        const b = await collectBackup(kv, cfg, staff, me, tz);
        return ok({ html: buildBackupHtml(b), name: (b.scope === 'all' ? 'MediRoster-backup-' : 'MediRoster-my-shifts-') + b.today + '.html', t: Date.now() });
      }
      case 'backupInfo': {
        needMgr(); const master = staff.find((x) => x.role === 'master') || {};
        return ok({ on: cfg.backupEmail !== false, last: await kv.get('backup/last'), email: cfg.backupTo || master.email || '', canEdit: isMaster });
      }
      case 'setBackup': {
        needMaster();
        if (p.on !== undefined) cfg.backupEmail = !!p.on;
        if (p.to !== undefined) { const t = clean(p.to, 120); if (t && !/^[^\s@<>]+@[^\s@<>]+\.[^\s@<>]+$/.test(t)) fail(400, 'Enter a valid email address.'); cfg.backupTo = t; }
        await saveCfg(); await log(me.name, p.to !== undefined ? 'Changed the daily backup email address' : (cfg.backupEmail ? 'Turned on' : 'Turned off') + ' the daily backup email'); return ok({ on: cfg.backupEmail !== false, email: cfg.backupTo || '' });
      }
      case 'backupNow': {
        needMaster(); const r = await sendBackupEmail({ kv, env, cfg, staff, tz, send });
        return ok({ ok: !!r.ok, status: String(r.status), to: r.to || '' });
      }
      case 'buzzList': {
        needBuzz();
        return ok({ staff: staff.filter((x) => x.id !== me.id).map((x) => ({ id: x.id, name: x.name, role: x.role, designation: x.designation || '', dept: x.dept })) });
      }
      case 'buzz': {
        needBuzz(); const t = find(p.id); if (t.id === me.id) fail(400, 'Choose someone else.');
        const lk = 'buzzlast/' + me.id, last = (await kv.get(lk)) || 0; if (Date.now() - last < 2500) fail(429, 'Please wait a moment before buzzing again.');
        await kv.set(lk, Date.now());
        const msg = clean(p.msg, 140), ts = Date.now(), label = (me.role === 'master' ? 'Master Admin ' : me.role === 'admin' ? 'Admin ' : '') + me.name;
        const devices = (await kv.list('push/' + t.id + '/')).length;
        await kv.set('buzz/' + t.id, { ts, name: label, msg });
        await notify([t.id], { title: '🔔 ' + label + ' is calling', body: msg || 'Please respond now', url: '/#buzz', tag: 'buzz-' + ts, buzz: { ts, name: label, msg } }, { ttl: 120, urgency: 'high' });
        await log(me.name, `Buzzed ${t.name}${msg ? ': "' + msg + '"' : ''}`);
        return ok({ ok: true, devices });
      }
      case 'setBuzzer': {
        needMaster(); const s = find(p.id); if (s.role === 'master') fail(400, 'The Master Admin always has the buzzer.');
        s.buzzer = !!p.on; await saveStaff(); await log(me.name, `${s.buzzer ? 'Gave' : 'Removed'} buzzer access ${s.buzzer ? 'to' : 'from'} ${s.name}`); return reply();
      }
      case 'previewChanges': {
        needMgr(); const list = Array.isArray(p.changes) ? p.changes.slice(0, 3000) : [];
        const r = await resolveChanges(kv, cfg, byId, list);
        return ok({ preview: previewOf(r.rows, r.noop, r.problems, cfg, byId) });
      }
      case 'applyChanges': {
        needMgr(); const list = Array.isArray(p.changes) ? p.changes.slice(0, 3000) : [];
        const r = await resolveChanges(kv, cfg, byId, list); await applyRows(kv, r.rows);
        const note = clean(p.note, 160);
        if (r.rows.length) await log(me.name, p.source === 'ai' ? `AI assistant: "${note}" - ${r.rows.length} roster changes` : p.source === 'undo' ? `Undid ${r.rows.length} roster changes` : `Roster import (${note || 'pasted text'}): ${r.rows.length} roster changes`);
        return reply({ applied: r.rows.length, noop: r.noop, problems: r.problems.slice(0, 20), undo: r.rows.map((x) => ({ sid: x.sid, dt: x.dt, tids: x.before, depts: x.beforeDepts, mode: 'set' })) });
      }
      case 'aiPlan': {
        needMgr(); const msg = clean(p.message, 2000); if (!msg) fail(400, 'Type a request first.');
        await aiGate(me.id);
        const today = todayIn(tz), cal = [...Array(35)].map((_, i) => { const d = ymd(Date.parse(today) + i * 864e5); return DAYS[new Date(d + 'T00:00:00Z').getUTCDay()] + ' ' + d; }).join(', ');
        const hist = (Array.isArray(p.history) ? p.history : []).slice(-6).map((h) => (h.role === 'user' ? 'MANAGER: ' : 'ASSISTANT: ') + clean(h.text, 300)).join('\n');
        const words = new Set((msg + ' ' + hist).toLowerCase().split(/[^a-z0-9]+/).filter((w) => w.length >= 2));
        const wl = [...words], pool = staff, nh = nameHints(msg, staff, cfg), dh = dateHints(msg, today), near = new Set(nh.people.map((x) => x.id));
        const cand = (pool.length <= 60 ? pool : pool.filter((s) => near.has(s.id) || normName(s.name).split(' ').some((w) => words.has(w) || (w.length >= 4 && wl.some((x) => x.length >= 4 && x.slice(0, 4) === w.slice(0, 4)))))).slice(0, 40);
        const user = `TODAY: ${DAYS[new Date(today + 'T00:00:00Z').getUTCDay()]} ${today}\nCALENDAR: ${cal}\nSHIFTS: ${cfg.tpl.map((t) => `${t.name} (${t.start}-${t.end})`).join('; ')}\nDEPARTMENTS: ${cfg.depts.join('; ')}\nCANDIDATES (id | name | department):\n${cand.map((s) => `${s.id} | ${s.name} | ${s.dept}`).join('\n') || '(none matched)'}\n${nh.text ? 'NAME HINTS (worked out by the server, spelling mistakes allowed):\n' + nh.text + '\n' : ''}${dh.text ? 'RESOLVED DATES (exact): ' + dh.text + '\n' : ''}${hist ? 'RECENT CONVERSATION:\n' + hist + '\n' : ''}REQUEST: ${msg}`;
        const snap = await rosterDigest(kv, cfg, staff, today), th = [termHints(msg, cfg.depts, 'department'), termHints(msg, cfg.tpl.map((t) => t.name), 'shift')].filter(Boolean).join('\n');
        const strong = msg.length > 140 || /\b(everyone|all staff|each|every|rest|rotate|balanced|fair|department|dept|except|whole|entire|month|roster for|who|free|cover|available|borrow|float|other department|another department)\b/i.test(msg);
        const out = await callAI(env, PLAN_SYSTEM, user + (th ? '\nDEPARTMENT AND SHIFT HINTS (spelling fixed by the server):\n' + th : '') + '\nROSTER SNAPSHOT (next 8 days; FREE = no shift that day; "(from X)" = lent from another department):\n' + snap, strong ? 16000 : 8500, strong);
        let reply0 = clean(out && out.reply, 500);
        const fixedRange = out ? applyDateHints([...(Array.isArray(out.ops) ? out.ops : []), out.gen && typeof out.gen === 'object' ? out.gen : null], dh) : null;
        if (fixedRange) { const nd = (d) => new Date(d + 'T00:00:00Z').toLocaleDateString('en-GB', { weekday: 'short', day: 'numeric', month: 'short', timeZone: 'UTC' }); reply0 = `Understood as the whole period: ${nd(fixedRange.from)} to ${nd(fixedRange.to)} (${(Date.parse(fixedRange.to) - Date.parse(fixedRange.from)) / 864e5 + 1} days).`; }
        if (out && out.gen && typeof out.gen === 'object') {
          const exg = expandOps(Array.isArray(out.ops) ? out.ops.slice(0, 40) : [], cfg, staff);
          const g = await genRoster(kv, out.gen, cfg, staff, exg.changes); g.problems.unshift(...exg.problems);
          if (!g.changes.length) return ok({ reply: reply0 || 'I could not build that roster.', problems: g.problems, preview: null, changes: [] });
          const r = await resolveChanges(kv, cfg, byId, g.changes);
          return ok({ reply: [reply0, g.note].filter(Boolean).join(' '), preview: previewOf(r.rows, r.noop, [...g.problems, ...r.problems], cfg, byId), changes: r.rows.map((x) => ({ sid: x.sid, dt: x.dt, tids: x.after, depts: x.depts, mode: 'set' })) });
        }
        const ex = expandOps(Array.isArray(out && out.ops) ? out.ops.slice(0, 10) : [], cfg, staff);
        if (!ex.changes.length) return ok({ reply: reply0 || 'I could not work out a change from that. Please say which person, which shift and which dates.', problems: ex.problems, preview: null, changes: [] });
        const r = await resolveChanges(kv, cfg, byId, ex.changes);
        return ok({ reply: reply0, preview: previewOf(r.rows, r.noop, [...ex.problems, ...r.problems], cfg, byId), changes: r.rows.map((x) => ({ sid: x.sid, dt: x.dt, tids: x.after, depts: x.depts, mode: 'set' })) });
      }
      case 'aiParse': {
        needMgr();
        const grid = p.mode === 'grid', text = String(p.text || '').slice(0, 14000);
        const imgs = (Array.isArray(p.images) ? p.images : []).slice(0, 3).filter((i) => i && /^image\/(jpeg|png|webp)$/.test(i.mime) && typeof i.data === 'string' && /^[A-Za-z0-9+/=]+$/.test(i.data.slice(0, 400)) && i.data.length < 6e6);
        if (!text.trim() && !imgs.length) fail(400, 'There is no text to read.');
        if (imgs.length && !(env.AI_API_KEY || env.GEMINI_API_KEY)) fail(400, 'Reading photos and scanned pages needs an AI key. The Master Admin needs to add AI_API_KEY (a free Gemini key works) in Cloudflare.');
        await aiGate(me.id);
        const hint = validDate(clean(p.hint, 10)) ? clean(p.hint, 10) : mondayOf(todayIn(tz)), note = clean(p.hint, 160);
        const user = `TODAY: ${todayIn(tz)}\nWEEKSTART (Monday): ${hint}\nFILE / CONTEXT: ${note}\nSHIFTS: ${cfg.tpl.map((t) => `${t.name} (${t.start}-${t.end})`).join('; ')}\n${grid ? 'Transcribe the table in the picture.' : 'TEXT:\n' + text}`;
        const out = await callAI(env, grid ? PARSE_GRID_SYSTEM : PARSE_SYSTEM, user, 60000, true, { images: imgs, perMs: 40000, maxOut: 16000 });
        if (grid) return ok({ grid: (Array.isArray(out && out.grid) ? out.grid : []).slice(0, 500).map((r) => (Array.isArray(r) ? r.slice(0, 80).map((x) => clean(x, 80)) : [])) });
        const rows = (Array.isArray(out && out.rows) ? out.rows : []).filter((r) => Array.isArray(r) && r.length >= 3).slice(0, 1500).map((r) => [clean(r[0], 80), clean(r[1], 10), clean(r[2], 80)]);
        return ok({ rows });
      }
      default: fail(400, 'Unknown request.');
    }
  } catch (e) {
    if (e instanceof HttpError) return { status: e.status, body: { error: e.message } };
    console.error('MediRoster server error:', e && e.message);
    return { status: 500, body: { error: 'Something went wrong on the server. Please try again.' } };
  }
}

/* ---------- automatic emails (called every 5 minutes) ---------- */
export async function runReminders({ kv, env, send = sendMail, at = new Date(), budgetMs = 20000 }) {
  const t0 = Date.now(), tz = zoneOf(env);
  const [staff, cfg] = await Promise.all([kv.get('staff'), kv.get('cfg')]);
  if (!staff || !cfg) return { sent: 0, due: 0, onboard: 0 };
  const w = wall(at, tz), base = Date.UTC(w.y, w.m - 1, w.d), nowWall = Date.UTC(w.y, w.m - 1, w.d, w.h, w.mi);
  const dates = [-1, 0, 1].map((o) => ymd(base + o * 864e5)), weeks = [...new Set(dates.map(mondayOf))];
  const roster = Object.assign({}, ...(await Promise.all(weeks.map((m) => readWeek(kv, m)))));
  const sentMap = {}; await Promise.all(dates.map(async (d) => { sentMap[d] = (await kv.get('sent/' + d)) || {}; }));
  const tplById = new Map(cfg.tpl.map((t) => [t.id, t])), due = [];
  for (const s of staff) for (const date of dates) for (const tid of asList(roster[s.id + '|' + date])) {
    const t = tplById.get(tid); if (!t) continue;
    const [sh, sm] = t.start.split(':').map(Number), [y, m, d] = date.split('-').map(Number), diff = nowWall - Date.UTC(y, m - 1, d, sh, sm);
    const stage = diff >= -30 * 6e4 && diff < -20 * 6e4 ? 'soon' : diff >= 0 && diff < 15 * 6e4 ? 'start' : null;
    if (!stage) continue;
    const k = `${s.id}|${date}|${t.id}|${stage}`; if (sentMap[date][k]) continue;
    due.push({ s, date, stage, k, at: (roster['D|' + s.id + '|' + date] || {})[tid] || '' });
  }
  const logs = []; let sent = 0;
  const entry = (msg) => logs.push({ ts: Date.now(), t: stamp(tz, at), who: 'System', msg });
  for (let i = 0; i < due.length && Date.now() - t0 < budgetMs; i += 8) {
    await Promise.all(due.slice(i, i + 8).map(async ({ s, date, stage, k, at: where }) => {
      sentMap[date][k] = Date.now();
      await pushUsers(kv, env, [s.id], stage === 'soon' ? { title: 'Shift starts in about 30 minutes', body: where ? `Report to the ${where} department. Get ready and clock in.` : 'Get ready and clock in at the hospital.', url: '/', tag: 'shift-' + date + '-' + k.split('|')[2] } : { title: 'Your shift has started', body: where ? `Please clock in and report to the ${where} department.` : 'Please clock in at the hospital.', url: '/', tag: 'shift-' + date + '-' + k.split('|')[2] }, { ttl: 1800, urgency: 'high', site: (env.SITE_URL || cfg.site || '') });
      // Shift reminders are phone notifications only. The only email the app sends is the welcome email with the login ID and password.
    }));
  }
  await Promise.all(dates.map((d) => kv.set('sent/' + d, sentMap[d])));
  kv.del('sent/' + ymd(base - 4 * 864e5)).catch(() => {});
  /* welcome emails queued by bulk import: 20 per run keeps Gmail within its daily limit */
  let onboard = 0; const queue = (await kv.list('onb/')).slice(0, 20), site = goodUrl(env.SITE_URL) || goodUrl(cfg.site);
  for (let i = 0; i < queue.length && Date.now() - t0 < budgetMs + 5000; i += 5) {
    await Promise.all(queue.slice(i, i + 5).map(async (qk) => {
      const id = qk.slice(4), s = staff.find((x) => x.id === id), a = s && (await kv.get('acct/' + id));
      await kv.del(qk);
      if (!s || !a || !a.setup || !a.temp) return;
      const r = await send(env, s.email, 'Welcome to MediRoster', onboardText(site, s.id, a.temp));
      if (r.ok) onboard++;
      entry(r.ok ? `📧 Automated email dispatched to: ${s.email} for Account Onboarding.` : `⚠ Onboarding email to ${s.email} failed (${r.status}). Share the temporary passcode manually (see Staff tab).`);
    }));
  }
  /* once a day (around 03:00 India time): remove photos and videos older than 30 days to keep the database small */
  if (kv.delPrefix && at.getUTCHours() === 21 && at.getUTCMinutes() < 5) {
    try {
      const cut = Date.now() - MEDIA_KEEP_DAYS * 864e5;
      for (const k of (await kv.list('media/')).filter((x) => x.endsWith('/m')).slice(0, 400)) { const m = await kv.get(k); if (m && m.ts < cut) await kv.delPrefix(k.slice(0, -1)); }
    } catch (e) { /* try again tomorrow */ }
  }
  /* daily backup file by email (about 06:00 local time): a copy that still works if this website is ever down */
  if (cfg.backupEmail !== false && w.h === 6 && w.mi < 5) {
    try {
      const last = await kv.get('backup/last');
      if (!last || last.date !== dates[1]) { const r = await sendBackupEmail({ kv, env, cfg, staff, tz, send, at }); entry(r.ok ? `📧 Daily backup file emailed to ${r.to}.` : `⚠ Daily backup email failed (${r.status}).`); }
    } catch (e) { entry('⚠ Daily backup email failed (' + clean(e && e.message, 60) + ').'); }
  }
  if (logs.length) { const ml = (await kv.get('maillog')) || []; await kv.set('maillog', [...logs.reverse(), ...ml].slice(0, 100)); }
  return { sent, due: due.length, onboard };
}
