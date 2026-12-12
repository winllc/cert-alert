// WEB-2 amplification probe against the isolated harness only: one request per size, sequential.
const s = require('./scen-users_default.json'); const r = s.requests ? s.requests[0] : s; const h = r.headers || s.headers;
const base = JSON.parse(r.body);
(async () => {
  for (const n of [0, 1000, 5000, 20000]) {
    const b = JSON.parse(JSON.stringify(base));
    const col = { data: 'dn', name: '', searchable: true, orderable: false, search: { value: '', regex: false, fixed: [] } };
    for (let i = 0; i < n; i++) b.columns.push(col);
    b.search = { value: 'zzq', regex: false, fixed: [] };
    const body = JSON.stringify(b); const t = Date.now();
    const res = await fetch('http://localhost:18080/api/v1/datatables/users', { method: 'POST', headers: { 'content-type': 'application/json', cookie: h.cookie, 'x-csrf-token': h['x-csrf-token'] }, body });
    const txt = await res.text();
    console.log(JSON.stringify({ extraColumns: n, bodyKB: Math.round(body.length / 1024), status: res.status, ms: Date.now() - t, resp: txt.slice(0, 90) }));
  }
})();
