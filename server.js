'use strict';
// DARK HUB multiplayer serveri. Tashqi kutubxona kerak emas, faqat Node.js (18 yoki yangi).
// Ishga tushirish:  node server.js     Soʻng brauzerda:  http://localhost:3000
const http = require('http'), fs = require('fs'), path = require('path'), crypto = require('crypto'), os = require('os');
const PORT = +process.env.PORT || 3000;
const DIR = __dirname, DATA = path.join(DIR, 'data');
const USERS_F = path.join(DATA, 'users.json'), ADMIN_F = path.join(DATA, 'admin.json');
if (!fs.existsSync(DATA)) fs.mkdirSync(DATA, { recursive: true });

// ---------- Saqlash (hisoblar) ----------
let users = {};
try { users = JSON.parse(fs.readFileSync(USERS_F, 'utf8')); } catch (e) { users = {}; }
let saveTimer = null;
function save() { clearTimeout(saveTimer); saveTimer = setTimeout(flush, 300); }
function flush() { try { fs.writeFileSync(USERS_F, JSON.stringify(users, null, 1)); } catch (e) { console.error('Saqlash xatosi:', e.message); } }
const hashPw = (pw, salt) => crypto.scryptSync(pw, salt, 32).toString('hex');
const same = (a, b) => { const x = Buffer.from(String(a)), y = Buffer.from(String(b)); return x.length === y.length && crypto.timingSafeEqual(x, y); };

// ---------- Admin paroli ----------
let adminCheck;
if (process.env.ADMIN_PASSWORD) {
  const p = process.env.ADMIN_PASSWORD;
  adminCheck = pw => same(pw, p);
} else {
  let ad = null;
  try { ad = JSON.parse(fs.readFileSync(ADMIN_F, 'utf8')); } catch (e) { ad = null; }
  if (!ad) {
    const pw = crypto.randomBytes(5).toString('hex'), salt = crypto.randomBytes(8).toString('hex');
    ad = { salt, hash: hashPw(pw, salt) };
    fs.writeFileSync(ADMIN_F, JSON.stringify(ad));
    console.log('\n  *** ADMIN PAROLI (faqat shu safar koʻrsatiladi, yozib oling): ' + pw + ' ***\n');
  }
  adminCheck = pw => same(hashPw(pw, ad.salt), ad.hash);
}

// ---------- HTTP (faqat index.html) ----------
const server = http.createServer((req, res) => {
  const url = (req.url || '/').split('?')[0];
  if (url === '/' || url === '/index.html') {
    fs.readFile(path.join(DIR, 'index.html'), (err, data) => {
      if (err) { res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' }); res.end('index.html topilmadi. U server.js bilan bir papkada boʻlishi kerak.'); return; }
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'X-Content-Type-Options': 'nosniff', 'Cache-Control': 'no-store' });
      res.end(data);
    });
  } else { res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' }); res.end('Topilmadi'); }
});

// ---------- WebSocket (RFC 6455, matnli xabarlar) ----------
const GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';
const clients = new Set(), rooms = new Map(), tokens = new Map();

function frame(c, op, payload) {
  if (c.sock.destroyed) return;
  const n = payload.length; let h;
  if (n < 126) { h = Buffer.alloc(2); h[1] = n; }
  else if (n < 65536) { h = Buffer.alloc(4); h[1] = 126; h.writeUInt16BE(n, 2); }
  else { h = Buffer.alloc(10); h[1] = 127; h.writeBigUInt64BE(BigInt(n), 2); }
  h[0] = 0x80 | op;
  try { c.sock.write(Buffer.concat([h, payload])); } catch (e) { /* uzilgan */ }
}
const send = (c, obj) => frame(c, 1, Buffer.from(JSON.stringify(obj)));
function kill(c) { try { c.sock.destroy(); } catch (e) { /* */ } }

server.on('upgrade', (req, sock) => {
  const key = req.headers['sec-websocket-key'];
  if (req.url !== '/ws' || !key) { sock.destroy(); return; }
  const origin = req.headers.origin;
  if (origin) { try { if (new URL(origin).host !== req.headers.host) { sock.destroy(); return; } } catch (e) { sock.destroy(); return; } }
  const acc = crypto.createHash('sha1').update(key + GUID).digest('base64');
  sock.write('HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ' + acc + '\r\n\r\n');
  const c = { sock, buf: Buffer.alloc(0), frag: null, name: null, admin: false, room: null, game: '', coins: 0, stats: {}, alive: true, cnt: 0, cntT: Date.now(), badAdmin: 0 };
  clients.add(c);
  sock.on('data', d => { c.alive = true; c.buf = Buffer.concat([c.buf, d]); if (c.buf.length > 200000) { kill(c); return; } parse(c); });
  sock.on('close', () => drop(c));
  sock.on('error', () => drop(c));
  send(c, { t: 'hello' });
});

function parse(c) {
  for (;;) {
    const b = c.buf; if (b.length < 2) return;
    const fin = !!(b[0] & 0x80), op = b[0] & 15, masked = !!(b[1] & 0x80);
    let len = b[1] & 127, off = 2;
    if (len === 126) { if (b.length < 4) return; len = b.readUInt16BE(2); off = 4; }
    else if (len === 127) { if (b.length < 10) return; len = Number(b.readBigUInt64BE(2)); off = 10; }
    if (len > 65536 || !masked) { kill(c); return; }
    const need = off + 4 + len; if (b.length < need) return;
    const mask = b.slice(off, off + 4), data = Buffer.alloc(len);
    for (let i = 0; i < len; i++) data[i] = b[off + 4 + i] ^ mask[i & 3];
    c.buf = b.slice(need);
    if (op === 8) { frame(c, 8, Buffer.alloc(0)); kill(c); return; }
    if (op === 9) { frame(c, 10, data); continue; }
    if (op === 10) continue;
    if (op === 1) c.frag = [data]; else if (op === 0 && c.frag) c.frag.push(data); else continue;
    if (fin && c.frag) { const txt = Buffer.concat(c.frag).toString('utf8'); c.frag = null; onText(c, txt); }
  }
}

// ---------- Yordamchilar ----------
const pub = u => ({ name: u.name, coins: u.coins, stats: u.stats });
const online = () => [...clients].filter(c => c.name);
function broadcastPlayers() {
  const list = online().map(c => ({ name: c.name, game: c.game || '', room: c.room || '' }));
  for (const c of online()) send(c, { t: 'players', list });
}
function roomInfo(r) { return { code: r.code, game: r.game, host: r.host, members: [...r.members], max: r.max }; }
function sendRoom(r) { for (const c of online()) if (r.members.has(c.name)) send(c, { t: 'room', room: roomInfo(r) }); }
function leaveRoom(c) {
  if (!c.room) return;
  const r = rooms.get(c.room); c.room = null;
  if (r) {
    r.members.delete(c.name);
    if (!r.members.size) rooms.delete(r.code);
    else { if (r.host === c.name) r.host = [...r.members][0]; sendRoom(r); }
  }
  if (c.name) send(c, { t: 'room', room: null });
}
function drop(c) {
  if (!clients.has(c)) return;
  clients.delete(c); leaveRoom(c);
  if (c.name) { const u = users[c.name.toLowerCase()]; if (u) { u.lastSeen = Date.now(); save(); } broadcastPlayers(); }
}
function login(c, u) {
  for (const o of online()) if (o !== c && o.name === u.name) { send(o, { t: 'kicked', msg: 'Hisobga boshqa joydan kirildi' }); kill(o); }
  c.name = u.name; c.coins = u.coins;
  const token = crypto.randomBytes(24).toString('hex'); tokens.set(token, u.name.toLowerCase());
  const pending = u.pending || 0; u.pending = 0; u.lastSeen = Date.now(); save();
  send(c, { t: 'auth', ok: true, user: pub(u), token, pending });
  broadcastPlayers();
}
const validName = n => typeof n === 'string' && /^[A-Za-z0-9_-]{3,16}$/.test(n);

// ---------- Xabarlar ----------
function onText(c, txt) {
  const now = Date.now();
  if (now - c.cntT > 1000) { c.cnt = 0; c.cntT = now; }
  if (++c.cnt > 80) return; // juda koʻp xabar
  let m; try { m = JSON.parse(txt); } catch (e) { return; }
  if (!m || typeof m.t !== 'string') return;
  switch (m.t) {
    case 'reg': {
      const name = m.name, pw = m.pw;
      if (!validName(name)) return send(c, { t: 'auth', ok: false, err: 'Ism 3–16 belgi: harf, raqam, _ yoki -' });
      if (typeof pw !== 'string' || pw.length < 4 || pw.length > 64) return send(c, { t: 'auth', ok: false, err: 'Parol 4–64 belgi boʻlsin' });
      const k = name.toLowerCase();
      if (users[k]) return send(c, { t: 'auth', ok: false, err: 'Bu ism band' });
      const salt = crypto.randomBytes(8).toString('hex');
      users[k] = { name, salt, hash: hashPw(pw, salt), created: Date.now(), blocked: false, coins: 120, stats: { plays: 0, wins: 0, deaths: 0, cards: 0, kills: 0 }, pending: 0, lastSeen: Date.now() };
      save(); return login(c, users[k]);
    }
    case 'login': {
      const u = typeof m.name === 'string' ? users[m.name.toLowerCase()] : null;
      if (!u || typeof m.pw !== 'string' || !same(hashPw(m.pw, u.salt), u.hash)) return send(c, { t: 'auth', ok: false, err: 'Ism yoki parol notoʻgʻri' });
      if (u.blocked) return send(c, { t: 'auth', ok: false, err: 'Hisob bloklangan' });
      return login(c, u);
    }
    case 'token': {
      const k = tokens.get(m.token), u = k && users[k];
      if (!u || u.blocked) return send(c, { t: 'auth', ok: false, err: '' });
      return login(c, u);
    }
    case 'status': {
      if (!c.name) return;
      const u = users[c.name.toLowerCase()], g = typeof m.game === 'string' ? m.game.slice(0, 40) : '';
      const changed = g !== c.game; c.game = g;
      if (Number.isFinite(m.coins)) { c.coins = m.coins; if (u) u.coins = m.coins; }
      if (m.stats && typeof m.stats === 'object' && u) u.stats = Object.assign(u.stats || {}, m.stats);
      save(); if (changed) broadcastPlayers(); return;
    }
    case 'chat': {
      if (!c.name || typeof m.text !== 'string') return;
      const text = m.text.slice(0, 200).trim(); if (!text) return;
      const msg = { t: 'chat', from: c.name, text, scope: c.room ? 'room' : 'all' };
      for (const o of online()) if (!c.room || o.room === c.room) send(o, msg);
      return;
    }
    case 'room.create': {
      if (!c.name) return; leaveRoom(c);
      let code; do { code = ''; for (let i = 0; i < 4; i++) code += 'ABCDEFGHJKLMNPQRSTUVWXYZ'[crypto.randomInt(24)]; } while (rooms.has(code));
      const r = { code, game: m.game === 'granny' ? 'granny' : 'granny', host: c.name, members: new Set([c.name]), max: 4 };
      rooms.set(code, r); c.room = code; sendRoom(r); broadcastPlayers(); return;
    }
    case 'room.join': {
      if (!c.name) return;
      const r = rooms.get(String(m.code || '').toUpperCase());
      if (!r) return send(c, { t: 'err', msg: 'Bunday xona yoʻq' });
      if (r.members.size >= r.max && !r.members.has(c.name)) return send(c, { t: 'err', msg: 'Xona toʻla' });
      leaveRoom(c); r.members.add(c.name); c.room = r.code; sendRoom(r); broadcastPlayers(); return;
    }
    case 'room.leave': leaveRoom(c); broadcastPlayers(); return;
    case 'room.start': {
      const r = c.room && rooms.get(c.room); if (!r || r.host !== c.name) return;
      const seed = crypto.randomInt(1, 2147483647), members = [...r.members];
      for (const o of online()) if (r.members.has(o.name)) send(o, { t: 'start', game: r.game, seed, members, host: r.host });
      return;
    }
    case 'pos': {
      if (!c.name || !c.room) return;
      const out = { t: 'pos', from: c.name, x: +m.x || 0, z: +m.z || 0, yaw: +m.yaw || 0, hide: !!m.hide, run: !!m.run };
      for (const o of online()) if (o !== c && o.room === c.room) send(o, out);
      return;
    }
    case 'ev': {
      if (!c.name || !c.room || !m.d || typeof m.d !== 'object') return;
      const s = JSON.stringify(m.d); if (s.length > 2000) return;
      const out = { t: 'ev', from: c.name, d: m.d };
      for (const o of online()) if (o !== c && o.room === c.room) send(o, out);
      return;
    }
    // ---------- Admin ----------
    case 'admin.login': {
      if (c.badAdmin >= 5) { kill(c); return; }
      if (typeof m.pw === 'string' && adminCheck(m.pw)) { c.admin = true; return send(c, { t: 'admin.ok' }); }
      c.badAdmin++; return send(c, { t: 'err', msg: 'Admin paroli notoʻgʻri' });
    }
    case 'admin.list': {
      if (!c.admin) return;
      const on = new Map(online().map(o => [o.name.toLowerCase(), o]));
      const list = Object.keys(users).map(k => { const u = users[k], o = on.get(k); return { name: u.name, online: !!o, game: o ? o.game : '', coins: o ? o.coins : u.coins, stats: u.stats || {}, blocked: !!u.blocked, lastSeen: u.lastSeen || 0 }; });
      return send(c, { t: 'admin', users: list });
    }
    case 'admin.block': {
      if (!c.admin) return; const u = users[String(m.name || '').toLowerCase()]; if (!u) return;
      u.blocked = !!m.on; save();
      if (u.blocked) for (const o of online()) if (o.name === u.name) { send(o, { t: 'kicked', msg: 'Hisobingiz bloklandi' }); kill(o); }
      return;
    }
    case 'admin.coins': {
      if (!c.admin) return; const u = users[String(m.name || '').toLowerCase()], n = Math.trunc(+m.n);
      if (!u || !Number.isFinite(n) || Math.abs(n) > 100000) return;
      const o = online().find(x => x.name === u.name);
      if (o) { send(o, { t: 'cmd', cmd: 'coins', n }); o.coins += n; } else u.pending = (u.pending || 0) + n;
      u.coins += n; save(); return;
    }
    case 'admin.kick': {
      if (!c.admin) return; for (const o of online()) if (o.name === m.name) { send(o, { t: 'kicked', msg: 'Admin sizni chiqardi' }); kill(o); }
      return;
    }
  }
}

// ---------- Yurak urishi (uzilgan ulanishlarni tozalash) ----------
setInterval(() => { for (const c of clients) { if (!c.alive) { kill(c); continue; } c.alive = false; frame(c, 9, Buffer.alloc(0)); } }, 25000);
process.on('SIGINT', () => { flush(); process.exit(0); });
process.on('SIGTERM', () => { flush(); process.exit(0); });

server.listen(PORT, '0.0.0.0', () => {
  console.log('\n  DARK HUB serveri ishga tushdi.');
  console.log('  Kompyuteringizda:  http://localhost:' + PORT);
  for (const list of Object.values(os.networkInterfaces())) for (const i of list || []) if (i.family === 'IPv4' && !i.internal) console.log('  Doʻstlar uchun (bir Wi-Fi/tarmoqda):  http://' + i.address + ':' + PORT);
  console.log('  Toʻxtatish: Ctrl+C\n');
});
module.exports = { server };
