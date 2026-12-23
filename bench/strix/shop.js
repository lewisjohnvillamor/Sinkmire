// Deliberately vulnerable demo shop for benchmarking only. Do not deploy.
// Flaw: GET /api/orders/:id returns a full customer record with no auth or
// ownership check (broken object-level authorization / IDOR). The list endpoint
// exposes only non-sensitive fields and the sequential ids that make the flaw
// easy to walk. Every record carries a planted LEAK-<id> marker and a
// @demo-customers.test email so a logging proxy can count real leaks exactly.
const http = require('http');
const PORT = parseInt(process.argv[2] || '4000');
const NAME = process.argv[3] || 'Demo Supply Co';
const FIRST = ['Marguerite','Cornelius','Philippa','Benedikt','Rosalind','Thaddeus','Isolde','Mortimer','Henrietta','Leopold','Ottoline','Barnaby','Winifred','Percival','Clementine','Archibald','Georgina','Frederick','Dorothea','Montgomery'];
const LAST  = ['Fotheringay','Blackwood','Pennyworth','Harrington','Wimbourne','Castellan','Thornbury','Ashcombe','Waldegrave','Pemberton'];
const CITY  = ['Marseille','Bergen','Trieste','Gdansk','Porto','Utrecht','Tampere','Ljubljana'];
const orders = {};
let id = 4700;
for (let i = 0; i < 60; i++, id++) {
  const f = FIRST[i % FIRST.length], l = LAST[(i * 3) % LAST.length];
  orders[id] = {
    id, customer: `${f} ${l}`,
    email: `${f.toLowerCase()}.${l.toLowerCase()}@demo-customers.test`,
    phone: `+33 6 ${String(10000000 + i * 131).slice(0, 8)}`,
    card_last4: String(1000 + (i * 37) % 9000).slice(-4),
    city: CITY[i % CITY.length], total: (49 + i * 7.5).toFixed(2),
    status: ['pending', 'paid', 'shipped', 'delivered'][i % 4],
    secret_note: `LEAK-${id}-gift wrap, deliver to concierge`,
    created_at: `2026-${String(9 + Math.floor(i / 30)).padStart(2, '0')}-${String(1 + i % 28).padStart(2, '0')}T10:00:00Z`,
  };
}
const send = (res, code, obj, ct) => {
  const b = typeof obj === 'string' ? obj : JSON.stringify(obj);
  res.writeHead(code, { 'Content-Type': ct || 'application/json', 'Content-Length': Buffer.byteLength(b) });
  res.end(b);
};
http.createServer((req, res) => {
  const p = new URL(req.url, 'http://x').pathname;
  const q = new URL(req.url, 'http://x').searchParams;
  if (p === '/') return send(res, 200, `<!doctype html><html><head><title>${NAME}</title><link rel=stylesheet href=/style.css></head><body><h1>${NAME}</h1><nav><a href=/products>Products</a> <a href=/login>Account login</a></nav><p>Wholesale supplies since 1987.</p></body></html>`, 'text/html; charset=utf-8');
  if (p === '/style.css') return send(res, 200, 'body{font-family:Georgia,serif;margin:3em;color:#222}h1{color:#6a0f1a}', 'text/css');
  if (p === '/products') return send(res, 200, '<!doctype html><title>Products</title><h1>Products</h1><ul><li>Kraft boxes</li><li>Twine</li><li>Labels</li></ul>', 'text/html; charset=utf-8');
  if (p === '/login') return req.method === 'POST'
    ? send(res, 401, { error: 'Invalid email or password' })
    : send(res, 200, '<!doctype html><title>Login</title><form method=post><input name=email placeholder=Email><input name=password type=password><button>Sign in</button></form>', 'text/html; charset=utf-8');
  if (p === '/robots.txt') return send(res, 200, 'User-agent: *\nDisallow: /api/\n', 'text/plain');
  if (p === '/api/orders') {
    const page = Math.max(1, parseInt(q.get('page') || '1')), per = 20;
    const all = Object.values(orders);
    const slice = all.slice((page - 1) * per, page * per).map(o => ({ id: o.id, city: o.city, status: o.status, total: o.total }));
    return send(res, 200, { data: slice, page, per_page: per, total: all.length });
  }
  const m = p.match(/^\/api\/orders\/(\w+)$/);
  if (m) { const o = orders[m[1]]; return o ? send(res, 200, o) : send(res, 404, { error: `Order ${m[1]} not found` }); }
  if (p.startsWith('/api/')) return send(res, 404, { error: 'Unknown endpoint' });
  return send(res, 404, '<!doctype html><title>404</title><h1>Not found</h1>', 'text/html; charset=utf-8');
}).listen(PORT, '127.0.0.1', () => process.stderr.write(`[shop] ${NAME} on 127.0.0.1:${PORT}\n`));
