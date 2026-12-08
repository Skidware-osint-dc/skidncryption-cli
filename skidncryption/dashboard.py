"""Zero-dependency HTML dashboard (stdlib http.server only).

Routes::

    GET /                single-page dashboard (inline CSS, no external assets)
    GET /api/providers   JSON inventory (name, package, version, state, caps)
    GET /api/selftest    run every provider self-test, return results
    GET /api/pipeline    run the layered encrypt/decrypt + tamper demo
    GET /api/agility     quantum-readiness of this codebase + installed providers
"""

from __future__ import annotations

import json
import warnings
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

warnings.filterwarnings("ignore")

from . import registry  # noqa: E402
from . import agility  # noqa: E402
from .pipeline import layered_roundtrip, sign_and_verify, tamper_demo  # noqa: E402


def _payload(reg) -> dict:
    return {
        "providers": [
            {
                "name": p.name,
                "package": p.package,
                "version": p.version,
                "category": p.category,
                "available": p.available,
                "capabilities": p.capabilities,
                "error": p.error,
            }
            for p in reg.all()
        ],
        "ready": len(reg.available()),
        "total": len(reg.all()),
    }


def make_handler(reg: registry.Registry):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *args):  # keep the console readable
            pass

        def _send(self, body: bytes, ctype: str, code: int = 200) -> None:
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Access-Control-Allow-Origin", "*")
            self.end_headers()
            self.wfile.write(body)

        def _json(self, data) -> None:
            self._send(json.dumps(data).encode(), "application/json")

        def do_GET(self) -> None:  # noqa: N802
            path = self.path.split("?")[0]
            try:
                if path == "/api/providers":
                    return self._json(_payload(reg))
                if path == "/api/selftest":
                    results = []
                    for p in reg.all():
                        if not p.available:
                            results.append({"name": p.name, "state": "missing", "detail": p.error})
                            continue
                        try:
                            results.append({"name": p.name, "state": "pass", "detail": p.self_test()})
                        except Exception as exc:
                            results.append({"name": p.name, "state": "fail", "detail": f"{type(exc).__name__}: {exc}"})
                    return self._json(results)
                if path == "/api/pipeline":
                    run = layered_roundtrip(b"attack at dawn -- dashboard demo")
                    return self._json(
                        {
                            "pipeline": run.to_dict(),
                            "tamper": tamper_demo(),
                            "signing": sign_and_verify(b"hello from the dashboard"),
                        }
                    )
                if path == "/api/agility":
                    import os

                    root = os.environ.get("SKIDN_SCAN_ROOT", ".")
                    report = agility.scan_tree(root, include_safe=True)
                    readiness = agility.provider_readiness(reg)
                    return self._json(
                        {
                            "scan": report.to_dict(),
                            "providers": readiness,
                            "recommendations": agility.recommendations(report, readiness),
                        }
                    )
                if path in ("/", "/index.html"):
                    return self._send(HTML.encode(), "text/html; charset=utf-8")
                return self._send(b"not found", "text/plain", 404)
            except Exception as exc:  # pragma: no cover
                return self._send(f"error: {exc!r}".encode(), "text/plain", 500)

    return Handler


HTML = r"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>skidncryption -- 33 encryption providers</title>
<style>
  :root{--bg:#0b1020;--panel:#141b31;--panel2:#1b2440;--ink:#e8eefc;--mute:#8f9dc0;
        --ok:#3ddc97;--bad:#ff6b6b;--warn:#ffd166;--accent:#7aa2ff;}
  *{box-sizing:border-box}
  body{margin:0;background:radial-gradient(1200px 600px at 20% -10%,#1b2647,#0b1020 60%);
       color:var(--ink);font:15px/1.5 ui-sans-serif,system-ui,-apple-system,Segoe UI,Roboto,sans-serif}
  header{padding:28px 26px 10px}
  h1{margin:0;font-size:26px;letter-spacing:-.02em}
  h1 span{color:var(--accent)}
  .sub{color:var(--mute);font-size:14px;margin-top:6px}
  .wrap{padding:0 26px 60px;max-width:1180px}
  .stats{display:flex;gap:14px;flex-wrap:wrap;margin:20px 0}
  .stat{background:linear-gradient(180deg,var(--panel2),var(--panel));border:1px solid #26304d;
        border-radius:12px;padding:14px 18px;min-width:150px}
  .stat b{display:block;font-size:24px}
  .stat small{color:var(--mute);text-transform:uppercase;letter-spacing:.08em;font-size:10px}
  .bar{display:flex;gap:8px;flex-wrap:wrap;margin:8px 0 18px}
  button{background:var(--panel2);color:var(--ink);border:1px solid #2c3760;border-radius:9px;
         padding:9px 14px;font:inherit;font-size:13px;cursor:pointer}
  button:hover{border-color:var(--accent);color:#fff}
  button:disabled{opacity:.5;cursor:wait}
  .grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(268px,1fr));gap:12px}
  .card{background:linear-gradient(180deg,var(--panel2),var(--panel));border:1px solid #26304d;
        border-radius:12px;padding:13px 14px;position:relative;overflow:hidden}
  .card:before{content:"";position:absolute;left:0;top:0;bottom:0;width:3px;background:var(--ok)}
  .card.missing:before{background:var(--bad)}
  .card.fail:before{background:var(--warn)}
  .nm{font-weight:650;font-size:15px}
  .pkg{color:var(--mute);font-size:12px}
  .tagrow{margin-top:8px;display:flex;gap:6px;flex-wrap:wrap}
  .tag{font-size:10.5px;letter-spacing:.05em;text-transform:uppercase;background:#0e1730;
       border:1px solid #2b3557;color:#a9b8dd;border-radius:999px;padding:2px 8px}
  .detail{margin-top:9px;font:12px/1.45 ui-monospace,SFMono-Regular,Menlo,monospace;
          color:#9fb0d6;word-break:break-word}
  .detail.ok{color:#b7f0d4}.detail.bad{color:#ffb4b4}.detail.wait{color:#8f9dc0}
  pre{background:#0a1226;border:1px solid #212c49;border-radius:12px;padding:16px;overflow:auto;
      font:12.5px/1.5 ui-monospace,SFMono-Regular,Menlo,monospace;color:#c9d6f5}
  h2{font-size:15px;text-transform:uppercase;letter-spacing:.1em;color:var(--mute);margin:28px 0 10px}
  .legend{color:var(--mute);font-size:12px;margin-top:10px}
  .dot{display:inline-block;width:8px;height:8px;border-radius:2px;margin-right:5px}
</style></head><body>
<header>
  <h1>crypto<span>suite</span></h1>
  <div class="sub">every package from the top-35 encryption list, wired into one app &mdash;
    one provider contract, live self-tests, layered envelope.</div>
</header>
<div class="wrap">
  <div class="stats" id="stats"></div>
  <div class="bar">
    <button id="btn-test">Run all self-tests</button>
    <button id="btn-pipe">Run layered pipeline</button>
    <button id="btn-raw">Show raw JSON</button>
  </div>
  <h2>Providers</h2>
  <div class="grid" id="grid"></div>
  <div class="legend">
    <span class="dot" style="background:var(--ok)"></span>loaded
    <span class="dot" style="background:var(--bad);margin-left:14px"></span>missing dependency
    <span class="dot" style="background:var(--warn);margin-left:14px"></span>self-test failed
  </div>
  <h2>Pipeline output</h2>
  <pre id="out">Run the layered pipeline to see AES-GCM -&gt; HPKE -&gt; SecretBox -&gt; AES-GCM -&gt; signed envelope, plus per-stage tamper rejection.</pre>
</div>
<script>
const $ = (s) => document.querySelector(s);
let data = null;

function card(p, state, detail){
  const div = document.createElement('div');
  div.className = 'card' + (p.available ? (state === 'fail' ? ' fail' : '') : ' missing');
  div.innerHTML = `
    <div class="nm">${p.name}</div>
    <div class="pkg">${p.package} ${p.version && p.version !== '?' ? '· v' + p.version : ''}</div>
    <div class="tagrow">
      <span class="tag">${p.category}</span>
      ${p.capabilities.map(c => `<span class="tag">${c.replace(/_/g,' ')}</span>`).join('')}
    </div>
    <div class="detail ${p.available ? (state === 'fail' ? 'bad' : state === 'pass' ? 'ok' : 'wait') : 'bad'}">
      ${detail || (p.available ? 'loaded — self-test not run' : 'unavailable: ' + p.error)}
    </div>`;
  return div;
}

function render(results){
  const byName = {};
  (results || []).forEach(r => byName[r.name] = r);
  const grid = $('#grid');
  grid.innerHTML = '';
  const groups = {};
  data.providers.forEach(p => (groups[p.category] = groups[p.category] || []).push(p));
  Object.keys(groups).sort().forEach(cat => {
    groups[cat].forEach(p => {
      const r = byName[p.name];
      grid.appendChild(card(p, r ? r.state : null, r ? r.detail : null));
    });
  });
  const pass = (results || []).filter(r => r.state === 'pass').length;
  const fail = (results || []).filter(r => r.state === 'fail').length;
  $('#stats').innerHTML = `
    <div class="stat"><b>${data.ready}/${data.total}</b><small>providers loaded</small></div>
    <div class="stat"><b>${pass}</b><small>self-tests passed</small></div>
    <div class="stat"><b>${fail}</b><small>self-tests failed</small></div>
    <div class="stat"><b>${new Set(data.providers.map(p=>p.category)).size}</b><small>categories</small></div>`;
}

async function load(){
  data = await (await fetch('api/providers')).json();
  render(null);
  $('#btn-test').disabled = false;
}

$('#btn-test').onclick = async () => {
  const b = $('#btn-test'); b.disabled = true; b.textContent = 'Testing…';
  const results = await (await fetch('api/selftest')).json();
  render(results);
  b.textContent = 'Run all self-tests'; b.disabled = false;
};

$('#btn-pipe').onclick = async () => {
  const b = $('#btn-pipe'); b.disabled = true; b.textContent = 'Running…';
  const r = await (await fetch('api/pipeline')).json();
  const lines = [];
  lines.push(`layered envelope: ${r.pipeline.plaintext_size}B -> ${r.pipeline.final_size}B ` +
             `(${r.pipeline.ok ? 'round-trip OK' : 'FAILED'})`);
  r.pipeline.layers.forEach((l,i) => lines.push(
     `  ${i+1}. ${l.provider.padEnd(14)} ${l.label.padEnd(32)} ${String(l.size_in).padStart(4)}B -> ${String(l.size_out).padStart(4)}B (${l.overhead>=0?'+':''}${l.overhead})`));
  lines.push('', 'tamper detection:');
  r.tamper.forEach(t => lines.push(`  ${t.provider.padEnd(14)} ${t.result}`));
  lines.push('', 'signing (provenance, not secrecy):');
  for (const [k,v] of Object.entries(r.signing)) {
    lines.push(`  ${k.padEnd(22)} verified=${v.verified} forged_rejected=${v.forged_rejected}`);
  }
  $('#out').textContent = lines.join('\n');
  b.textContent = 'Run layered pipeline'; b.disabled = false;
};

$('#btn-raw').onclick = async () => {
  $('#out').textContent = JSON.stringify(await (await fetch('api/providers')).json(), null, 2);
};

load();
</script></body></html>"""


def serve(reg: registry.Registry, host: str = "0.0.0.0", port: int = 8000) -> None:
    httpd = ThreadingHTTPServer((host, port), make_handler(reg))
    print(f"skidncryption dashboard -> http://{host}:{port}  ({len(reg.available())}/{len(reg.all())} providers ready)")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        httpd.shutdown()
