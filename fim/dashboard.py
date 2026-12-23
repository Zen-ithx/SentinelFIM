"""Local-only, read-only security event dashboard."""
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
from urllib.parse import urlsplit

HTML = """<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>SentinelFIM | Endpoint security</title><style>
:root{color-scheme:dark;--bg:#0c1118;--panel:#141d28;--muted:#94a3b8;--border:#263548;--accent:#5eead4}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:#e7eef7;font:14px system-ui,sans-serif}
header{display:flex;justify-content:space-between;align-items:center;padding:20px clamp(16px,4vw,56px);border-bottom:1px solid var(--border)}
h1{font-size:24px;margin:0;color:var(--accent);letter-spacing:-.5px}header span{color:var(--muted)}
main{max-width:1300px;margin:auto;padding:28px clamp(16px,4vw,48px)}
h2{font-size:18px;margin:0 0 8px}p{color:var(--muted);margin:4px 0 18px}
.metrics{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:12px;margin:24px 0}
.metric,.panel{border:1px solid var(--border);background:var(--panel);border-radius:12px;padding:18px}
.metric span{display:block;font-size:12px;color:var(--muted)}.metric strong{font-size:30px;display:block;margin-top:8px}
.controls{display:flex;gap:10px;flex-wrap:wrap;margin-bottom:14px}
input,select{background:#0c1118;border:1px solid var(--border);color:inherit;padding:10px;border-radius:8px}
input{flex:1;min-width:180px}.table{overflow:auto}table{width:100%;border-collapse:collapse;text-align:left}th,td{padding:12px 10px;border-bottom:1px solid var(--border);vertical-align:top;overflow-wrap:anywhere}th{font-size:12px;color:var(--muted);white-space:nowrap}td:first-child{white-space:nowrap}.sev{font-weight:700}.HIGH,.CRITICAL{color:#fda4af}.MEDIUM{color:#fcd34d}.LOW,.INFO{color:#5eead4}
@media(max-width:650px){.metrics{grid-template-columns:repeat(2,1fr)}header span{display:none}.panel{padding:10px}}
</style></head><body>
<header><h1>SentinelFIM</h1><span>Local security telemetry</span></header>
<main><h2>Endpoint integrity events</h2><p id="status">Reading security events...</p>
<section class="metrics"><div class="metric"><span>Recent events</span><strong id="total">0</strong></div><div class="metric"><span>High / critical</span><strong id="high">0</strong></div><div class="metric"><span>Content / metadata changes</span><strong id="modified">0</strong></div><div class="metric"><span>Renames</span><strong id="renames">0</strong></div></section>
<section class="panel"><div class="controls"><input id="search" placeholder="Search events or paths" aria-label="Search events"><select id="severity" aria-label="Severity filter"><option value="">All severities</option><option>CRITICAL</option><option>HIGH</option><option>MEDIUM</option><option>LOW</option><option>INFO</option></select></div>
<div class="table"><table><thead><tr><th>Time (local)</th><th>Severity</th><th>Event</th><th>File / destination</th><th>Integrity / details</th></tr></thead><tbody id="rows"></tbody></table></div></section></main>
<script>
let events=[];const el=id=>document.getElementById(id);
function cell(row,value,cls){const td=row.insertCell();td.textContent=value??"";if(cls)td.className=cls;}
function render(){
const term=el("search").value.toLowerCase(), sev=el("severity").value;
el("total").textContent=events.length;
el("high").textContent=events.filter(e=>["HIGH","CRITICAL"].includes(e.severity)).length;
el("modified").textContent=events.filter(e=>["MODIFIED","METADATA_CHANGED"].includes(e.event)).length;
el("renames").textContent=events.filter(e=>e.event.includes("RENAMED")).length;
el("rows").replaceChildren();
for(const e of events.filter(e=>(!sev||e.severity===sev)&&JSON.stringify(e).toLowerCase().includes(term))){
const row=el("rows").insertRow();cell(row,new Date(e.timestamp).toLocaleString());cell(row,e.severity,"sev "+e.severity);
cell(row,e.event);cell(row,[e.path,e.destination].filter(Boolean).join(" → "));cell(row,[e.integrity,e.destination_integrity,e.message].filter(Boolean).join(" | "));}
}
async function refresh(){try{const response=await fetch("/api/events",{cache:"no-store"});if(!response.ok)throw Error("Server error");events=await response.json();el("status").textContent="Latest "+events.length+" recorded events · Refreshes every 2 seconds";render();}catch(e){el("status").textContent="Unable to load events: "+e.message;}}
el("search").addEventListener("input",render);el("severity").addEventListener("change",render);
refresh();setInterval(refresh,2000);
</script></body></html>"""


def recent_events(path: Path, limit=250):
    out = deque(maxlen=limit)
    if not path.exists():
        return []
    # Bound work by reading only the last 2 MiB of the append-only log.
    with path.open("rb") as handle:
        handle.seek(0, 2)
        size = handle.tell()
        if size > 2 * 1024 * 1024:
            handle.seek(size - 2 * 1024 * 1024)
            handle.readline()
        else:
            handle.seek(0)
        for line in handle:
            try:
                record = json.loads(line)
                if isinstance(record, dict) and "event" in record:
                    out.append(record)
            except (ValueError, UnicodeError):
                continue
    return list(reversed(out))


def dashboard(state: Path, port=8765):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.headers.get("Host") not in {f"127.0.0.1:{port}", f"localhost:{port}"}:
                self.send_error(403)
                return
            route = urlsplit(self.path).path
            if route == "/":
                data = HTML.encode("utf-8")
                mime = "text/html; charset=utf-8"
            elif route == "/api/events":
                data = json.dumps(recent_events(state / "events.jsonl")).encode()
                mime = "application/json"
            else:
                self.send_error(404)
                return
            self.send_response(200)
            self.send_header("Content-Type", mime)
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *_):
            pass

    with ThreadingHTTPServer(("127.0.0.1", port), Handler) as server:
        print(f"Dashboard: http://127.0.0.1:{port} (Ctrl+C to stop)")
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
