// node load2.js <base> <scenario.json> <concurrency> <seconds>
const [, , BASE, SCEN, CONC, SECS] = process.argv;
const scen = require(require('path').resolve(SCEN));
function pct(s, p) { return s.length ? s[Math.min(s.length - 1, Math.floor(s.length * p))] : 0; }
(async () => {
  const lat = [], statuses = {}; let bytes = 0, errors = 0, i = 0;
  const end = Date.now() + Number(SECS) * 1000;
  async function worker() {
    while (Date.now() < end) {
      const r0 = scen.requests[(i++) % scen.requests.length];
      const t = process.hrtime.bigint();
      try {
        const r = await fetch(BASE + r0.url, { method: r0.method, headers: { ...scen.headers, ...(r0.body ? { 'content-type': 'application/json' } : {}) }, body: r0.body || undefined, redirect: 'manual' });
        const b = await r.arrayBuffer(); bytes += b.byteLength; statuses[r.status] = (statuses[r.status] || 0) + 1;
      } catch (e) { errors++; }
      lat.push(Number(process.hrtime.bigint() - t) / 1e6);
    }
  }
  const t0 = Date.now(); await Promise.all(Array.from({ length: Number(CONC) }, worker));
  const dur = (Date.now() - t0) / 1000; lat.sort((a, b) => a - b);
  console.log(JSON.stringify({ name: scen.name, concurrency: Number(CONC), seconds: dur, requests: lat.length, rps: +(lat.length / dur).toFixed(1),
    p50: +pct(lat, .5).toFixed(1), p95: +pct(lat, .95).toFixed(1), p99: +pct(lat, .99).toFixed(1), max: +(lat[lat.length - 1] || 0).toFixed(1), statuses, errors, avgKB: +(bytes / Math.max(1, lat.length) / 1024).toFixed(1) }));
})();
