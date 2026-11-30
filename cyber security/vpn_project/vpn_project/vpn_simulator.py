"""
VPN Tunnel & Encryption Simulator
---------------------------------
Single-file mini project: UDP "VPN" server + client + crypto engine +
live web dashboard. Uses only the Python standard library, so it runs
the same on Windows, Linux and macOS.

Run:   python vpn_simulator.py
Open:  http://127.0.0.1:8080   (opens automatically)

NOTE: This is an EDUCATIONAL simulation. The key exchange and cipher are
simplified and must NOT be used to protect real data.
"""

import hashlib
import hmac
import json
import secrets
import socket
import threading
import time
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

# --------------------------------------------------------------------------
# CONFIGURATION
# --------------------------------------------------------------------------
VPN_SERVER_HOST = "127.0.0.1"
VPN_SERVER_PORT = 51820          # Standard WireGuard UDP port
WEB_DASHBOARD_PORT = 8080
MAX_LOGS = 50

# --------------------------------------------------------------------------
# SHARED STATE (protected by a lock because several threads touch it)
# --------------------------------------------------------------------------
lock = threading.RLock()
state = {
    "tunnel_active": False,
    "client_virtual_ip": "10.0.0.2",
    "server_virtual_ip": "10.0.0.1",
    "client_public_key": "",
    "server_public_key": "",
    "session_key_hex": "",
    "handshake_time": "Not Connected",
    "bytes_sent": 0,
    "bytes_received": 0,
    "packets_ok": 0,
    "packets_blocked": 0,
    "packet_logs": [],
}


def add_log(entry: dict):
    with lock:
        state["packet_logs"].insert(0, entry)
        del state["packet_logs"][MAX_LOGS:]


# --------------------------------------------------------------------------
# CRYPTOGRAPHIC ENGINE  (simulates ChaCha20-Poly1305 style: stream XOR + MAC)
# --------------------------------------------------------------------------
class VPNCrypto:
    def __init__(self):
        self.private_key = secrets.token_bytes(32)
        self.public_key = hashlib.sha256(self.private_key).hexdigest()[:32]
        self.session_key = None

    def derive_shared_session(self, peer_public_key: str) -> str:
        # Sorted so client and server derive the exact same secret
        ordered = "".join(sorted([self.public_key, peer_public_key])).encode()
        self.session_key = hashlib.sha256(ordered).digest()
        return self.session_key.hex()[:32]

    def encrypt_packet(self, plaintext: str) -> bytes:
        data = plaintext.encode()
        nonce = secrets.token_bytes(8)
        keystream = hashlib.pbkdf2_hmac(
            "sha256", self.session_key, nonce, 1000, dklen=max(len(data), 1)
        )
        ciphertext = bytes(a ^ b for a, b in zip(data, keystream))
        mac = hmac.new(self.session_key, nonce + ciphertext, hashlib.sha256).digest()[:16]
        return nonce + mac + ciphertext

    def decrypt_packet(self, packet: bytes) -> str:
        if len(packet) < 24:
            raise ValueError("Packet too short.")
        nonce, mac, ciphertext = packet[:8], packet[8:24], packet[24:]
        expected = hmac.new(self.session_key, nonce + ciphertext, hashlib.sha256).digest()[:16]
        if not hmac.compare_digest(mac, expected):
            raise ValueError("Integrity check failed! Packet tampered.")
        keystream = hashlib.pbkdf2_hmac(
            "sha256", self.session_key, nonce, 1000, dklen=max(len(ciphertext), 1)
        )
        return bytes(a ^ b for a, b in zip(ciphertext, keystream)).decode()


server_crypto = VPNCrypto()
client_crypto = VPNCrypto()


# --------------------------------------------------------------------------
# VPN SERVER (UDP listener)
# --------------------------------------------------------------------------
def run_vpn_server():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((VPN_SERVER_HOST, VPN_SERVER_PORT))
    print(f"[VPN Server] Listening on {VPN_SERVER_HOST}:{VPN_SERVER_PORT} "
          f"(virtual IP {state['server_virtual_ip']})")

    while True:
        try:
            data, addr = sock.recvfrom(4096)
        except OSError:
            # Windows raises WinError 10054 on UDP when a peer socket closed.
            continue

        try:
            if data.startswith(b"HANDSHAKE:"):
                client_pub = data.decode().split(":", 1)[1]
                server_crypto.derive_shared_session(client_pub)
                sock.sendto(f"HANDSHAKE_ACK:{server_crypto.public_key}".encode(), addr)
            else:
                msg = server_crypto.decrypt_packet(data)
                with lock:
                    state["bytes_received"] += len(data)
                ack = f"ACK from {state['server_virtual_ip']} -> received '{msg}'"
                sock.sendto(server_crypto.encrypt_packet(ack), addr)
        except Exception as e:  # tampered / malformed packet
            print(f"[VPN Server] Dropped packet: {e}")
            try:
                sock.sendto(b"ERR:" + str(e).encode(), addr)
            except OSError:
                pass


# --------------------------------------------------------------------------
# VPN CLIENT ACTIONS
# --------------------------------------------------------------------------
def establish_vpn_tunnel():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(2.0)
    try:
        sock.sendto(f"HANDSHAKE:{client_crypto.public_key}".encode(),
                    (VPN_SERVER_HOST, VPN_SERVER_PORT))
        resp, _ = sock.recvfrom(4096)
    finally:
        sock.close()
    server_pub = resp.decode().split(":", 1)[1]
    session_hex = client_crypto.derive_shared_session(server_pub)
    with lock:
        state.update(
            tunnel_active=True,
            client_public_key=client_crypto.public_key,
            server_public_key=server_pub,
            session_key_hex=session_hex,
            handshake_time=time.strftime("%H:%M:%S"),
        )


def disconnect_tunnel():
    with lock:
        state.update(
            tunnel_active=False,
            session_key_hex="",
            handshake_time="Not Connected",
        )


def transmit_message(message: str, mode: str):
    """mode: 'plain' | 'vpn' | 'tamper'"""
    ts = time.strftime("%H:%M:%S")

    if mode == "plain":
        add_log({
            "time": ts,
            "mode": "NO VPN (Unencrypted)",
            "src": "192.168.1.20 (Public Wi-Fi)",
            "dst": "192.168.1.10:80",
            "sniffer_view": message,
            "server_view": message,
            "status": "EXPOSED",
            "detail": "Plaintext visible to attackers.",
        })
        return

    with lock:
        active = state["tunnel_active"]
    if not active:
        establish_vpn_tunnel()

    blob = client_crypto.encrypt_packet(message)
    if mode == "tamper":  # flip one bit of the ciphertext in transit
        b = bytearray(blob)
        b[-1] ^= 0x01
        blob = bytes(b)

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(2.0)
    try:
        sock.sendto(blob, (VPN_SERVER_HOST, VPN_SERVER_PORT))
        with lock:
            state["bytes_sent"] += len(blob)
        reply, _ = sock.recvfrom(4096)
    finally:
        sock.close()

    base = {
        "time": ts,
        "src": f"{state['client_virtual_ip']} -> 192.168.1.20",
        "dst": f"192.168.1.10:51820 -> {state['server_virtual_ip']}",
        "sniffer_view": blob.hex()[:64] + "...",
    }
    if reply.startswith(b"ERR:"):
        with lock:
            state["packets_blocked"] += 1
        add_log({**base,
                 "mode": "VPN - TAMPERED PACKET",
                 "server_view": "(packet dropped)",
                 "status": "BLOCKED",
                 "detail": reply[4:].decode()})
    else:
        ack = client_crypto.decrypt_packet(reply)
        with lock:
            state["packets_ok"] += 1
        add_log({**base,
                 "mode": "VPN TUNNEL (Encrypted UDP 51820)",
                 "server_view": f"{message}  |  [{ack}]",
                 "status": "SECURE",
                 "detail": "Encrypted & HMAC authenticated."})


# --------------------------------------------------------------------------
# WEB DASHBOARD
# --------------------------------------------------------------------------
PAGE = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>VPN Tunnel Simulator</title>
<style>
  :root{
    --bg:#070b17; --panel:#0f172a; --panel2:#111c34; --line:#1e2b4a;
    --text:#e6edf7; --muted:#8a9bb8; --cyan:#22d3ee; --blue:#3b82f6;
    --green:#22c55e; --red:#ef4444; --amber:#f59e0b; --violet:#8b5cf6;
  }
  *{box-sizing:border-box}
  body{margin:0;font-family:'Segoe UI',system-ui,Arial,sans-serif;color:var(--text);
    background:radial-gradient(1200px 600px at 10% -10%,#16254d55,transparent),
               radial-gradient(900px 500px at 100% 0%,#3b1d6e44,transparent),var(--bg);
    min-height:100vh}
  .wrap{max-width:1200px;margin:0 auto;padding:28px 20px 60px}
  header{display:flex;align-items:center;justify-content:space-between;gap:16px;flex-wrap:wrap}
  h1{margin:0;font-size:26px;letter-spacing:.3px}
  h1 span{background:linear-gradient(90deg,var(--cyan),var(--violet));-webkit-background-clip:text;
    background-clip:text;color:transparent}
  .sub{color:var(--muted);margin:4px 0 0;font-size:14px}
  .pill{display:inline-flex;align-items:center;gap:8px;padding:8px 14px;border-radius:999px;
    font-weight:600;font-size:13px;border:1px solid var(--line);background:var(--panel)}
  .dot{width:10px;height:10px;border-radius:50%;background:var(--red);box-shadow:0 0 10px var(--red)}
  .on .dot{background:var(--green);box-shadow:0 0 12px var(--green);animation:pulse 1.6s infinite}
  @keyframes pulse{50%{opacity:.4}}

  .stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:14px;margin:22px 0}
  .stat{background:linear-gradient(180deg,var(--panel2),var(--panel));border:1px solid var(--line);
    border-radius:14px;padding:16px}
  .stat b{display:block;font-size:24px;margin-top:4px}
  .stat small{color:var(--muted);text-transform:uppercase;letter-spacing:.8px;font-size:11px}

  .topo{background:var(--panel);border:1px solid var(--line);border-radius:16px;padding:22px;
    display:flex;align-items:center;justify-content:space-between;gap:10px;margin-bottom:22px}
  .node{text-align:center;min-width:120px}
  .node .ico{font-size:34px}
  .node small{display:block;color:var(--muted);font-family:Consolas,monospace;margin-top:4px}
  .link{flex:1;height:44px;position:relative;display:flex;align-items:center}
  .wire{width:100%;height:4px;border-radius:4px;background:#26345a;position:relative;overflow:hidden}
  .on .wire{height:18px;background:linear-gradient(90deg,#0e7490,#6d28d9);border-radius:10px}
  .wire::after{content:"";position:absolute;inset:0;
    background:repeating-linear-gradient(90deg,transparent 0 18px,#ffffff55 18px 24px);
    animation:flow 1s linear infinite;opacity:0}
  .on .wire::after{opacity:1}
  @keyframes flow{to{transform:translateX(24px)}}
  .link label{position:absolute;top:-20px;width:100%;text-align:center;font-size:12px;color:var(--muted)}

  .grid{display:grid;grid-template-columns:1fr 1fr;gap:20px}
  @media(max-width:850px){.grid{grid-template-columns:1fr}.topo{flex-direction:column}.link{width:100%}}
  .card{background:var(--panel);border:1px solid var(--line);border-radius:16px;padding:22px}
  .card h3{margin:0 0 14px;font-size:16px;color:var(--cyan)}
  .kv{display:grid;grid-template-columns:150px 1fr;gap:8px 10px;font-size:13px;margin-bottom:16px}
  .kv span{color:var(--muted)}
  code{font-family:Consolas,monospace;color:var(--amber);word-break:break-all}
  input[type=text]{width:100%;padding:12px;border-radius:10px;border:1px solid var(--line);
    background:#0a1226;color:var(--text);font-size:14px;margin-bottom:12px;outline:none}
  input[type=text]:focus{border-color:var(--cyan)}
  button{padding:10px 16px;border:0;border-radius:10px;font-weight:700;font-size:13px;cursor:pointer;
    color:#fff;margin:0 8px 8px 0;transition:transform .1s,filter .15s}
  button:hover{filter:brightness(1.15)} button:active{transform:scale(.97)}
  .b-connect{background:linear-gradient(90deg,#0284c7,#2563eb)}
  .b-off{background:#b91c1c}
  .b-plain{background:#d97706}
  .b-vpn{background:#16a34a}
  .b-tamper{background:#7c3aed}
  .b-ghost{background:#26345a}

  .tablecard{margin-top:22px;overflow-x:auto}
  table{width:100%;border-collapse:collapse;font-size:13px}
  th{background:#16213e;color:var(--cyan);text-align:left;padding:12px;white-space:nowrap}
  td{padding:12px;border-bottom:1px solid var(--line);vertical-align:top}
  td.mono{font-family:Consolas,monospace;font-size:12px;word-break:break-all;max-width:260px}
  .badge{padding:4px 10px;border-radius:6px;font-weight:700;font-size:12px;white-space:nowrap}
  .SECURE{background:#14532d;color:#86efac}
  .EXPOSED{background:#7f1d1d;color:#fca5a5}
  .BLOCKED{background:#4c1d95;color:#ddd6fe}
  .empty{text-align:center;color:var(--muted);padding:30px}
  .toast{position:fixed;bottom:20px;right:20px;background:#1e293b;border:1px solid var(--line);
    padding:12px 18px;border-radius:10px;display:none}
  footer{text-align:center;color:var(--muted);font-size:12px;margin-top:30px}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <h1><span>VPN Tunnel</span> &amp; Encryption Simulator</h1>
      <p class="sub">Real-time UDP cryptographic tunnel &amp; packet-sniffer comparison</p>
    </div>
    <div id="pill" class="pill"><span class="dot"></span><span id="pillText">Disconnected</span></div>
  </header>

  <div class="stats">
    <div class="stat"><small>Bytes Sent</small><b id="sSent">0</b></div>
    <div class="stat"><small>Bytes Received</small><b id="sRecv">0</b></div>
    <div class="stat"><small>Secure Packets</small><b id="sOk" style="color:var(--green)">0</b></div>
    <div class="stat"><small>Blocked Packets</small><b id="sBlocked" style="color:var(--violet)">0</b></div>
  </div>

  <div id="topo" class="topo">
    <div class="node"><div class="ico">&#128187;</div><b>Client</b><small id="cIp">10.0.0.2</small></div>
    <div class="link"><label id="linkLabel">no tunnel</label><div class="wire"></div></div>
    <div class="node"><div class="ico">&#128375;&#65039;</div><b>Attacker</b><small>sniffing Wi-Fi</small></div>
    <div class="link"><div class="wire"></div></div>
    <div class="node"><div class="ico">&#128737;&#65039;</div><b>VPN Server</b><small id="sIp">10.0.0.1</small></div>
  </div>

  <div class="grid">
    <div class="card">
      <h3>1. VPN Tunnel Interface (wg0)</h3>
      <div class="kv">
        <span>Client public key</span><code id="ck">-</code>
        <span>Server public key</span><code id="sk">-</code>
        <span>Session secret</span><code id="ss">-</code>
        <span>Latest handshake</span><b id="hs">Not Connected</b>
      </div>
      <button class="b-connect" onclick="act('connect')">Establish VPN Handshake</button>
      <button class="b-off" onclick="act('disconnect')">Disconnect Tunnel</button>
    </div>

    <div class="card">
      <h3>2. Transmit Sensitive Data</h3>
      <p class="sub" style="margin-bottom:12px">Send a confidential message and compare what an attacker sees with and without the VPN.</p>
      <input id="payload" type="text" value="Username: admin | Password: Secret@2026">
      <button class="b-plain" onclick="send('plain')">Send WITHOUT VPN</button>
      <button class="b-vpn" onclick="send('vpn')">Send WITH VPN</button>
      <button class="b-tamper" onclick="send('tamper')">Simulate Tampering</button>
    </div>
  </div>

  <div class="card tablecard">
    <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:10px">
      <h3 style="margin:0">Packet Log</h3>
      <button class="b-ghost" onclick="act('clear')" style="margin:0">Clear Log</button>
    </div>
    <table>
      <thead><tr>
        <th>Time</th><th>Mode</th><th>Routing Path</th>
        <th>What Hacker / Wireshark Sees</th><th>What VPN Server Decrypts</th><th>Status</th>
      </tr></thead>
      <tbody id="rows"><tr><td colspan="6" class="empty">No packets yet. Send a message above.</td></tr></tbody>
    </table>
  </div>
  <footer>Educational simulation - not for protecting real data.</footer>
</div>
<div id="toast" class="toast"></div>

<script>
const $ = id => document.getElementById(id);
const esc = s => String(s).replace(/[&<>"']/g, c =>
  ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));

function toast(msg){
  const t=$('toast'); t.textContent=msg; t.style.display='block';
  clearTimeout(toast.t); toast.t=setTimeout(()=>t.style.display='none',2500);
}

async function api(path, body){
  const r = await fetch(path, body ? {method:'POST',headers:{'Content-Type':'application/json'},
    body:JSON.stringify(body)} : undefined);
  return r.json();
}

async function act(a){
  const r = await api('/api/'+a, {});
  if(r.error) toast(r.error); refresh();
}
async function send(mode){
  const r = await api('/api/send', {payload:$('payload').value, mode});
  if(r.error) toast(r.error); refresh();
}

function render(s){
  const on = s.tunnel_active;
  $('pill').classList.toggle('on', on);
  $('topo').classList.toggle('on', on);
  $('pillText').textContent = on ? 'Tunnel Active' : 'Disconnected';
  $('linkLabel').textContent = on ? 'encrypted tunnel' : 'no tunnel';
  $('ck').textContent = s.client_public_key || '-';
  $('sk').textContent = s.server_public_key || '-';
  $('ss').textContent = s.session_key_hex || '-';
  $('hs').textContent = s.handshake_time;
  $('sSent').textContent = s.bytes_sent;
  $('sRecv').textContent = s.bytes_received;
  $('sOk').textContent = s.packets_ok;
  $('sBlocked').textContent = s.packets_blocked;
  $('cIp').textContent = s.client_virtual_ip;
  $('sIp').textContent = s.server_virtual_ip;

  $('rows').innerHTML = s.packet_logs.length ? s.packet_logs.map(l => `
    <tr>
      <td>${esc(l.time)}</td>
      <td>${esc(l.mode)}</td>
      <td class="mono">${esc(l.src)}<br>${esc(l.dst)}</td>
      <td class="mono">${esc(l.sniffer_view)}</td>
      <td class="mono">${esc(l.server_view)}</td>
      <td><span class="badge ${esc(l.status)}">${esc(l.status)}</span><br>
          <small style="color:var(--muted)">${esc(l.detail)}</small></td>
    </tr>`).join('')
    : '<tr><td colspan="6" class="empty">No packets yet. Send a message above.</td></tr>';
}

async function refresh(){ try{ render(await api('/api/state')); }catch(e){} }
refresh(); setInterval(refresh, 1500);
</script>
</body>
</html>
"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):  # keep console clean
        pass

    def _json(self, obj, code=200):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/api/state":
            with lock:
                return self._json(state)
        if self.path in ("/", "/index.html"):
            body = PAGE.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        self._json({"error": "not found"}, 404)

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        try:
            data = json.loads(self.rfile.read(length) or b"{}")
        except ValueError:
            return self._json({"error": "bad json"}, 400)

        try:
            if self.path == "/api/connect":
                establish_vpn_tunnel()
            elif self.path == "/api/disconnect":
                disconnect_tunnel()
            elif self.path == "/api/clear":
                with lock:
                    state["packet_logs"].clear()
            elif self.path == "/api/send":
                payload = str(data.get("payload", "")).strip()
                mode = data.get("mode", "vpn")
                if not payload:
                    return self._json({"error": "Message is empty"}, 400)
                if mode not in ("plain", "vpn", "tamper"):
                    return self._json({"error": "bad mode"}, 400)
                transmit_message(payload[:500], mode)
            else:
                return self._json({"error": "not found"}, 404)
        except socket.timeout:
            return self._json({"error": "VPN server did not respond (timeout)"}, 504)
        except Exception as e:
            return self._json({"error": str(e)}, 500)
        self._json({"ok": True})


# --------------------------------------------------------------------------
# MAIN
# --------------------------------------------------------------------------
def main():
    print("VPN project started successfully")
    threading.Thread(target=run_vpn_server, daemon=True).start()
    time.sleep(0.3)

    httpd = ThreadingHTTPServer(("127.0.0.1", WEB_DASHBOARD_PORT), Handler)
    url = f"http://127.0.0.1:{WEB_DASHBOARD_PORT}"
    print(f"[Dashboard] {url}   (press Ctrl+C to stop)")
    threading.Timer(0.8, lambda: webbrowser.open(url)).start()
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")


if __name__ == "__main__":
    main()
