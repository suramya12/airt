// Lab target `notes` (Node.js, no packages). Synthetic data, vulnerable on purpose.
//
// Planted, one per route (lab/ground-truth.yaml is the list the benchmark scores against):
//   /files           the file name is joined to the public folder with no check that the result stays inside it
//   /preview         the server fetches whatever address `url` names and returns the answer
//   PATCH /api/me    every field of the JSON body is copied onto the user record, the role included
//   /api/me          the Origin header is echoed back together with Access-Control-Allow-Credentials
'use strict';
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const PUBLIC = path.join(__dirname, 'public');
const SEED = JSON.parse(fs.readFileSync(process.env.LAB_SEED || '/srv/seed.json', 'utf8')).users;
const users = {};
for (const [name, u] of Object.entries(SEED)) users[name] = { username: u.username, role: u.role, bio: '' };
const sessions = new Map();
const NAV = '<p><a href="/">Home</a> | <a href="/files?name=welcome.txt">Welcome note</a> | ' +
  '<a href="/preview?url=http://127.0.0.1:3000/files%3Fname%3Dwelcome.txt">Link preview</a> | ' +
  '<a href="/login">Sign in</a> | <a href="/api/me">My profile (JSON)</a></p>';

function escapeHtml(s) {
  return String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

function send(res, status, body, headers) {
  const data = Buffer.from(typeof body === 'string' ? body : JSON.stringify(body));
  res.writeHead(status, Object.assign({
    'Content-Type': typeof body === 'string' ? 'text/html; charset=utf-8' : 'application/json',
    'Content-Length': data.length,
  }, headers || {}));
  res.end(data);
}

function page(title, body) {
  return `<!doctype html><html><head><title>${escapeHtml(title)} - Lab notes</title></head><body>` +
    `<h1>${escapeHtml(title)}</h1>${NAV}${body}</body></html>`;
}

function currentUser(req) {
  const m = /(?:^|;\s*)notes_sid=([^;]+)/.exec(req.headers.cookie || '');
  return m ? users[sessions.get(m[1])] : undefined;
}

function readBody(req) {
  return new Promise((resolve) => {
    let data = '';
    req.on('data', (c) => { if (data.length < 8192) data += c; });
    req.on('end', () => resolve(data));
  });
}

function cors(req) {
  const origin = req.headers.origin;
  return origin ? { 'Access-Control-Allow-Origin': origin, 'Access-Control-Allow-Credentials': 'true', Vary: 'Origin' } : {};
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, 'http://notes.lab.test');
  const route = url.pathname;
  try {
    if (route === '/') return send(res, 200, page('Notes', '<p>Shared notes for the team. Synthetic content.</p>'));
    if (route === '/files') {
      const name = url.searchParams.get('name') || 'welcome.txt';
      fs.readFile(path.join(PUBLIC, name), 'utf8', (err, text) => {
        if (err) return send(res, 404, page('Not found', '<p>No such note.</p>'));
        send(res, 200, page(name, `<pre>${escapeHtml(text)}</pre>`));
      });
      return;
    }
    if (route === '/preview') {
      const target = url.searchParams.get('url');
      if (!target) return send(res, 400, page('Link preview', '<p>Give a url.</p>'));
      const answer = await fetch(target, { signal: AbortSignal.timeout(4000), redirect: 'manual' });
      const text = (await answer.text()).slice(0, 2000);
      return send(res, 200, page('Link preview', `<p>Status ${answer.status}</p><pre>${escapeHtml(text)}</pre>`));
    }
    if (route === '/login' && req.method === 'GET') {
      return send(res, 200, page('Sign in', '<form method="post" action="/login"><input name="username">' +
        '<input name="password" type="password"><button>Sign in</button></form>'));
    }
    if (route === '/login' && req.method === 'POST') {
      const form = new URLSearchParams(await readBody(req));
      const known = SEED[form.get('username') || ''];
      if (!known || known.password !== form.get('password')) return send(res, 401, page('Sign in', '<p>Wrong user name or password.</p>'));
      const sid = crypto.randomBytes(18).toString('base64url');
      sessions.set(sid, known.username);
      return send(res, 302, '', { Location: '/api/me', 'Set-Cookie': `notes_sid=${sid}; Path=/` });
    }
    if (route === '/api/me') {
      const me = currentUser(req);
      if (!me) return send(res, 401, { error: 'sign in first' }, cors(req));
      if (req.method === 'PATCH' || req.method === 'POST') {
        let change;
        try { change = JSON.parse(await readBody(req)); } catch (e) { return send(res, 400, { error: 'JSON body expected' }, cors(req)); }
        if (change && typeof change === 'object' && !Array.isArray(change)) {
          for (const key of Object.keys(change)) me[key] = change[key];
        }
      }
      return send(res, 200, me, cors(req));
    }
    if (route === '/api/admin/users') {
      const me = currentUser(req);
      if (!me) return send(res, 401, { error: 'sign in first' });
      if (me.role !== 'admin') return send(res, 403, { error: 'administrators only' });
      return send(res, 200, { users: Object.values(users) });
    }
    return send(res, 404, page('Not found', ''));
  } catch (e) {
    return send(res, 502, page('Error', `<p>${escapeHtml(e.name)}</p>`));
  }
});

server.listen(Number(process.env.PORT || 3000), '0.0.0.0');
