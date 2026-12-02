const crypto = require('crypto');
const E = process.env;
const SITE = (E.SITE_URL || '').replace(/\/$/, '');
const RU = E.UPSTASH_REDIS_REST_URL || E.KV_REST_API_URL;
const RK = E.UPSTASH_REDIS_REST_TOKEN || E.KV_REST_API_TOKEN;
const TW = E.X_TWEET_ID, TARGET = E.X_TARGET;
const b64 = b => Buffer.from(b).toString('base64url');
const sign = s => crypto.createHmac('sha256', E.SESSION_SECRET).update(s).digest('base64url');
const pack = o => { const p = b64(JSON.stringify(o)); return p + '.' + sign(p); };
const unpack = s => {
  try {
    const [p, g] = (s || '').split('.');
    const want = sign(p);
    if (!g || g.length !== want.length || !crypto.timingSafeEqual(Buffer.from(g), Buffer.from(want))) return null;
    const o = JSON.parse(Buffer.from(p, 'base64url'));
    return o.exp > Date.now() ? o : null;
  } catch { return null; }
};
const r = async (...c) => (await (await fetch(RU, { method: 'POST', headers: { Authorization: 'Bearer ' + RK }, body: JSON.stringify(c) })).json()).result;
const x = async (p, t) => (await fetch('https://api.x.com' + p, { headers: { Authorization: 'Bearer ' + t } })).json();
const cookies = req => Object.fromEntries((req.headers.cookie || '').split(/;\s*/).filter(Boolean).map(c => { const i = c.indexOf('='); return [c.slice(0, i), c.slice(i + 1)]; }));
const ck = (n, v, age) => `${n}=${v}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${age}`;

module.exports = async (req, res) => {
  const a = req.query.a, C = cookies(req);
  const send = (o, c = 200) => res.status(c).json(o);
  const sess = unpack(C.s);
  const open = E.WL_OPEN !== '0';

  if (a === 'login') {
    const verifier = b64(crypto.randomBytes(32)), state = b64(crypto.randomBytes(16));
    const q = new URLSearchParams({
      response_type: 'code', client_id: E.X_CLIENT_ID, redirect_uri: SITE + '/api/x/callback',
      scope: 'tweet.read users.read follows.read like.read', state,
      code_challenge: crypto.createHash('sha256').update(verifier).digest('base64url'), code_challenge_method: 'S256'
    });
    res.setHeader('Set-Cookie', ck('xs', pack({ state, verifier, exp: Date.now() + 600000 }), 600));
    return res.redirect(302, 'https://x.com/i/oauth2/authorize?' + q);
  }

  if (a === 'callback') {
    const xs = unpack(C.xs), fail = () => res.redirect(302, SITE + '/?xerr=1#wl');
    if (!xs || !req.query.code || xs.state !== req.query.state) return fail();
    try {
      const tk = await (await fetch('https://api.x.com/2/oauth2/token', {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded', Authorization: 'Basic ' + Buffer.from(E.X_CLIENT_ID + ':' + E.X_CLIENT_SECRET).toString('base64') },
        body: new URLSearchParams({ grant_type: 'authorization_code', code: req.query.code, redirect_uri: SITE + '/api/x/callback', code_verifier: xs.verifier, client_id: E.X_CLIENT_ID })
      })).json();
      if (!tk.access_token) return fail();
      const me = (await x('/2/users/me', tk.access_token)).data;
      if (!me) return fail();
      await r('SET', 'wl:t:' + me.id, tk.access_token, 'EX', 3600);
      res.setHeader('Set-Cookie', [ck('s', pack({ id: me.id, u: me.username, exp: Date.now() + 3600000 }), 3600), ck('xs', '', 0)]);
      return res.redirect(302, SITE + '/#wl');
    } catch { return fail(); }
  }

  if (a === 'status') {
    const rec = sess && await r('HGET', 'wl:list', sess.id);
    return send({
      open, target: TARGET, tweet: TW, user: sess && sess.u,
      wallet: rec ? JSON.parse(rec).wallet : null,
      verified: !!(sess && await r('GET', 'wl:ok:' + sess.id))
    });
  }

  if (a === 'export') {
    if (!E.ADMIN_KEY || req.query.key !== E.ADMIN_KEY) return send({ error: 'no' }, 403);
    const h = await r('HGETALL', 'wl:list'), rows = [];
    for (let i = 1; i < h.length; i += 2) rows.push(JSON.parse(h[i]));
    res.setHeader('Content-Type', 'text/plain; charset=utf-8');
    return res.send(rows.map(o => req.query.handles ? o.wallet + ',@' + o.handle : o.wallet).join('\n'));
  }

  if (req.method !== 'POST' || !['verify', 'submit'].includes(a)) return send({ error: 'bad' }, 404);
  if (!sess) return send({ error: 'login' }, 401);
  if (!open) return send({ error: 'closed' }, 403);

  if (a === 'verify') {
    if (await r('INCR', 'wl:n:' + sess.id) === 1) await r('EXPIRE', 'wl:n:' + sess.id, 3600);
    if (Number(await r('GET', 'wl:n:' + sess.id)) > 5) return send({ error: 'limit' }, 429);
    const token = await r('GET', 'wl:t:' + sess.id);
    if (!token) return send({ error: 'login' }, 401);
    const [u, l, t] = await Promise.all([
      x(`/2/users/by/username/${TARGET}?user.fields=connection_status`, token),
      x(`/2/users/${sess.id}/liked_tweets?max_results=20`, token),
      x(`/2/users/${sess.id}/tweets?max_results=20&tweet.fields=referenced_tweets,conversation_id`, token)
    ]);
    const bad = [u, l, t].find(o => o.title);
    if (bad) return send({ error: bad.title }, bad.status === 401 ? 401 : 502);
    const refs = p => p.referenced_tweets || [], T = t.data || [];
    const out = {
      follow: ((u.data || {}).connection_status || []).includes('following'),
      like: (l.data || []).some(p => p.id === TW),
      rt: T.some(p => refs(p).some(q => q.type === 'retweeted' && q.id === TW)),
      comment: T.some(p => p.conversation_id === TW && refs(p).some(q => q.type === 'replied_to'))
    };
    out.ok = out.follow && out.like && out.rt && out.comment;
    if (out.ok) await r('SET', 'wl:ok:' + sess.id, '1', 'EX', 86400);
    return send(out);
  }

  const wallet = String((req.body || {}).wallet || '').trim().toLowerCase();
  if (!/^0x[0-9a-f]{40}$/.test(wallet)) return send({ error: 'wallet' }, 400);
  const prev = await r('HGET', 'wl:list', sess.id);
  if (!prev && !(await r('GET', 'wl:ok:' + sess.id))) return send({ error: 'verify' }, 403);
  const owner = await r('GET', 'wl:w:' + wallet);
  if (owner && owner !== sess.id) return send({ error: 'taken' }, 409);
  if (prev && JSON.parse(prev).wallet !== wallet) await r('DEL', 'wl:w:' + JSON.parse(prev).wallet);
  await r('SET', 'wl:w:' + wallet, sess.id);
  await r('HSET', 'wl:list', sess.id, JSON.stringify({ handle: sess.u, wallet, ts: Date.now() }));
  return send({ ok: true });
};
