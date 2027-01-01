#!/usr/bin/env python3
"""Diagnostic réseau de proxies et intégration Scamalytics IP Fraud Risk API v3."""
import base64
import csv
import hmac
import io
import ipaddress
import json
import os
import re
import socket
import struct
import threading
import secrets
import time
import urllib.error
import urllib.parse
import urllib.request
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HOST = os.getenv("HOST", "0.0.0.0")
PORT = int(os.getenv("PORT", "10000"))
APP_PASSWORD = os.getenv("APP_PASSWORD", "")
SCAMALYTICS_NODE = os.getenv("SCAMALYTICS_NODE", "api12").strip()
ECHO_HOST = "api.ipify.org"
MAX_REQUEST_BYTES = 100_000
SESSION_TTL_SECONDS = 8 * 60 * 60
_SCAMALYTICS_SESSIONS = {}
_SCAMALYTICS_SESSIONS_LOCK = threading.Lock()


class UpstreamError(RuntimeError):
    """Erreur provenant du service Scamalytics."""


def create_scamalytics_session(username, api_key, node):
    """Store API credentials in process memory and return an unguessable session token."""
    now = time.time()
    token = secrets.token_urlsafe(32)
    with _SCAMALYTICS_SESSIONS_LOCK:
        expired = [key for key, value in _SCAMALYTICS_SESSIONS.items() if value["expires_at"] <= now]
        for key in expired:
            _SCAMALYTICS_SESSIONS.pop(key, None)
        _SCAMALYTICS_SESSIONS[token] = {
            "username": username,
            "api_key": api_key,
            "node": node,
            "expires_at": now + SESSION_TTL_SECONDS,
        }
    return token


def get_scamalytics_session(cookie_header):
    """Resolve the HttpOnly session cookie to credentials held only in server memory."""
    cookie = SimpleCookie()
    try:
        cookie.load(cookie_header or "")
        morsel = cookie.get("scamalytics_session")
        token = morsel.value if morsel else ""
    except Exception:
        token = ""
    if not token:
        return None
    now = time.time()
    with _SCAMALYTICS_SESSIONS_LOCK:
        session = _SCAMALYTICS_SESSIONS.get(token)
        if not session:
            return None
        if session["expires_at"] <= now:
            _SCAMALYTICS_SESSIONS.pop(token, None)
            return None
        return dict(session)


def parse_proxy(line, default_port=""):
    """Formats : user:password@host:port, host:port@user:password,
    ou host:port:user:password. Le port peut être omis avec default_port.
    """
    value = (line or "").strip()
    scheme_match = re.match(r"^([a-z][a-z0-9+.-]*)://", value, flags=re.I)
    if scheme_match:
        scheme = scheme_match.group(1).lower()
        if scheme == "https":
            raise ValueError("Les proxies HTTPS/TLS ne sont pas pris en charge. Choisis HTTP ou SOCKS5.")
        if scheme not in ("http", "socks5", "socks5h"):
            raise ValueError("Schéma proxy non pris en charge")
        value = value[scheme_match.end():]
    if not value:
        raise ValueError("Ligne proxy vide")

    host = port = user = password = None
    if "@" in value:
        left, right = value.rsplit("@", 1)
        right_host, right_sep, right_port = right.rpartition(":")
        left_host, left_sep, left_port = left.rpartition(":")

        # Format URI courant : username:password@host:port
        if right_sep and right_port.isdigit():
            user, sep, password = left.partition(":")
            if not sep:
                raise ValueError("Identifiants proxy invalides : username:password attendu")
            host, port = right_host, right_port
        # Format alternatif : host:port@username:password
        elif left_sep and left_port.isdigit():
            host, port = left_host, left_port
            user, sep, password = right.partition(":")
            if not sep:
                raise ValueError("Identifiants proxy invalides : username:password attendu")
        elif default_port:
            user, sep, password = left.partition(":")
            if not sep:
                raise ValueError("Identifiants proxy invalides : username:password attendu")
            host, port = right, default_port
        else:
            raise ValueError("Port absent : indique le port exact du proxy")
    else:
        parts = value.split(":", 3)
        if len(parts) != 4:
            raise ValueError("Format attendu : user:password@host:port ou host:port:user:password")
        host, port, user, password = parts

    host = (host or "").strip()
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    if not host or not user or password is None or password == "":
        raise ValueError("Hôte, username ou password manquant")
    if not str(port).isdigit() or not 1 <= int(port) <= 65535:
        raise ValueError("Port invalide : il doit être compris entre 1 et 65535")
    if len(user.encode("utf-8")) > 255 or len(password.encode("utf-8")) > 255:
        raise ValueError("Identifiants trop longs pour le test SOCKS5")
    return host, int(port), user, password


def read_exact(sock, size):
    chunks = bytearray()
    while len(chunks) < size:
        part = sock.recv(size - len(chunks))
        if not part:
            raise OSError("Connexion interrompue pendant la négociation du proxy")
        chunks.extend(part)
    return bytes(chunks)


def decode_chunked(body):
    """Décode un corps HTTP avec Transfer-Encoding: chunked."""
    decoded = bytearray()
    remaining = body
    while True:
        line, separator, remaining = remaining.partition(b"\r\n")
        if not separator:
            raise OSError("Réponse HTTP chunked incomplète")
        try:
            chunk_size = int(line.split(b";", 1)[0].strip(), 16)
        except ValueError as exc:
            raise OSError("Taille de chunk HTTP invalide") from exc
        if chunk_size == 0:
            return bytes(decoded)
        if len(remaining) < chunk_size + 2:
            raise OSError("Corps HTTP chunked tronqué")
        decoded.extend(remaining[:chunk_size])
        remaining = remaining[chunk_size + 2:]


def read_http_response(sock, max_bytes=65536):
    data = bytearray()
    while len(data) < max_bytes:
        part = sock.recv(min(4096, max_bytes - len(data)))
        if not part:
            break
        data.extend(part)
        if b"\r\n\r\n" in data:
            head, _, body = bytes(data).partition(b"\r\n\r\n")
            headers = {}
            for line in head.split(b"\r\n")[1:]:
                name, separator, value = line.partition(b":")
                if separator:
                    headers[name.decode("latin1").strip().lower()] = value.decode("latin1").strip().lower()
            length = headers.get("content-length")
            if length and length.isdigit() and len(body) >= int(length):
                break
    head, separator, body = bytes(data).partition(b"\r\n\r\n")
    if not separator:
        raise OSError("Réponse HTTP incomplète du proxy")
    status_line = head.split(b"\r\n", 1)[0]
    if b" 200 " not in status_line:
        raise OSError("Réponse du proxy : " + status_line.decode("latin1", "replace")[:160])
    headers = {}
    for line in head.split(b"\r\n")[1:]:
        name, sep, value = line.partition(b":")
        if sep:
            headers[name.decode("latin1").strip().lower()] = value.decode("latin1").strip().lower()
    if "chunked" in headers.get("transfer-encoding", ""):
        body = decode_chunked(body)
    elif headers.get("content-length", "").isdigit():
        body = body[:int(headers["content-length"])]
    return body


def get_exit_ip(host, port, username, password, protocol):
    started = time.perf_counter()
    with socket.create_connection((host, port), timeout=20) as conn:
        conn.settimeout(20)
        if protocol == "socks5":
            # Offre sans authentification et username/password.
            conn.sendall(b"\x05\x02\x00\x02")
            version, method = read_exact(conn, 2)
            if version != 5 or method == 0xFF:
                raise OSError("Le proxy SOCKS5 refuse les méthodes d'authentification proposées")
            if method == 0x02:
                user_bytes = username.encode("utf-8")
                password_bytes = password.encode("utf-8")
                conn.sendall(b"\x01" + bytes([len(user_bytes)]) + user_bytes
                             + bytes([len(password_bytes)]) + password_bytes)
                auth_version, auth_status = read_exact(conn, 2)
                if auth_version != 1 or auth_status != 0:
                    raise OSError("Identifiants SOCKS5 refusés")
            elif method != 0x00:
                raise OSError(f"Méthode d'authentification SOCKS5 inconnue : {method}")

            target = ECHO_HOST.encode("ascii")
            conn.sendall(b"\x05\x01\x00\x03" + bytes([len(target)]) + target + struct.pack(">H", 80))
            version, reply, _, address_type = read_exact(conn, 4)
            if version != 5 or reply != 0:
                raise OSError(f"Échec de connexion SOCKS5 (code {reply})")
            if address_type == 1:
                read_exact(conn, 4)
            elif address_type == 4:
                read_exact(conn, 16)
            elif address_type == 3:
                read_exact(conn, read_exact(conn, 1)[0])
            else:
                raise OSError("Type d'adresse SOCKS5 invalide")
            read_exact(conn, 2)
            conn.sendall(
                f"GET / HTTP/1.1\r\nHost: {ECHO_HOST}\r\nAccept: text/plain\r\nConnection: close\r\n\r\n".encode()
            )
        elif protocol == "http":
            token = base64.b64encode(f"{username}:{password}".encode("utf-8")).decode("ascii")
            request = (
                f"GET http://{ECHO_HOST}/ HTTP/1.1\r\n"
                f"Host: {ECHO_HOST}\r\n"
                f"Accept: text/plain\r\n"
                f"Proxy-Authorization: Basic {token}\r\n"
                "Connection: close\r\n\r\n"
            )
            conn.sendall(request.encode("ascii"))
        else:
            raise ValueError("Protocole non pris en charge")

        body = read_http_response(conn)
    output = body.decode("ascii", "ignore").strip()
    try:
        parsed_ip = str(ipaddress.ip_address(output))
    except ValueError as exc:
        raise OSError("Le service de vérification n'a pas renvoyé une adresse IP valide") from exc
    return parsed_ip, round((time.perf_counter() - started) * 1000, 1)


def api_json(url):
    request = urllib.request.Request(
        url,
        headers={"Accept": "application/json", "User-Agent": "proxy-network-diagnostics/2.1"},
    )
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            payload = response.read(2_000_000)
    except urllib.error.HTTPError as exc:
        body = exc.read(4000).decode("utf-8", "replace")
        try:
            parsed = json.loads(body)
            scam = parsed.get("scamalytics") or {}
            message = scam.get("error") or parsed.get("error") or body
        except (ValueError, AttributeError):
            message = body or exc.reason
        raise UpstreamError(f"Scamalytics HTTP {exc.code}: {str(message)[:500]}") from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise UpstreamError(f"Connexion Scamalytics impossible : {exc}") from exc

    try:
        parsed = json.loads(payload.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise UpstreamError("Scamalytics a renvoyé une réponse JSON invalide") from exc
    if not isinstance(parsed, dict):
        raise UpstreamError("La réponse Scamalytics n'est pas un objet JSON")
    return parsed



def api_raw_response(url):
    """Return the Scamalytics HTTP status and original response body without interpreting it."""
    request = urllib.request.Request(
        url,
        headers={"Accept": "application/json", "User-Agent": "scamalytics-raw-client/1.0"},
    )
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            status = response.status
            headers = response.headers
            payload = response.read(2_000_000)
    except urllib.error.HTTPError as exc:
        # Keep the upstream error payload too: the user asked for the raw response.
        status = exc.code
        headers = exc.headers
        payload = exc.read(2_000_000)
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise UpstreamError(f"Connexion Scamalytics impossible : {exc}") from exc

    return {
        "http_status": status,
        "content_type": headers.get("Content-Type", "") if headers else "",
        "raw_body": payload.decode("utf-8", "replace"),
    }


def diagnose(config, api_credentials=None):
    """Resolve one proxy's exit IP and return the unmodified Scamalytics response body."""
    host, port, proxy_username, proxy_password = parse_proxy(
        config.get("line", ""), config.get("default_port", "")
    )
    protocol = (config.get("protocol", "http") or "http").lower()
    if protocol not in ("http", "socks5"):
        raise ValueError("Choisis HTTP ou SOCKS5")

    api_credentials = api_credentials or {}
    api_username = (api_credentials.get("username") or "").strip()
    api_key = (api_credentials.get("api_key") or "").strip()
    if not api_username or not api_key:
        raise ValueError("Configure d'abord ton username et ta clé API Scamalytics.")

    node = (api_credentials.get("node") or SCAMALYTICS_NODE).strip()
    if node not in ("api11", "api12"):
        raise ValueError("Nœud Scamalytics invalide : choisis api12 ou api11.")

    # One connection attempt and one Scamalytics request per proxy line.
    output_ip, latency_ms = get_exit_ip(
        host, port, proxy_username, proxy_password, protocol
    )
    query = {"key": api_key, "ip": output_ip}
    test_mode = bool(config.get("test_mode"))
    if test_mode:
        query["test"] = "1"
    url = (
        f"https://{node}.scamalytics.com/v3/"
        f"{urllib.parse.quote(api_username, safe='')}?"
        f"{urllib.parse.urlencode(query)}"
    )
    upstream = api_raw_response(url)

    return {
        "proxy_endpoint": f"{host}:{port}",
        "protocol": protocol,
        "exit_ip": output_ip,
        "connection_latency_ms": latency_ms,
        "test_mode": test_mode,
        "scamalytics_http_status": upstream["http_status"],
        "scamalytics_content_type": upstream["content_type"],
        # This is the response body as Scamalytics sent it; no normalization,
        # field filtering, scoring, or home-made interpretation is applied.
        "scamalytics_raw_body": upstream["raw_body"],
    }


def export_csv(rows):
    stream = io.StringIO(newline="")
    fields = sorted({key for row in rows for key in row})
    writer = csv.DictWriter(stream, fieldnames=fields, extrasaction="ignore")
    writer.writeheader()
    for row in rows:
        writer.writerow({
            key: json.dumps(value, ensure_ascii=False) if isinstance(value, (list, dict)) else value
            for key, value in row.items()
        })
    return stream.getvalue()


PAGE = r"""<!doctype html>
<html lang="fr">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Scamalytics — réponses brutes</title>
<style>
:root{color-scheme:dark;--bg:#15181d;--panel:#20252d;--line:#3a424e;--muted:#aeb8c6;--accent:#e5a13b}
*{box-sizing:border-box}
body{background:var(--bg);color:#eef1f5;font:15px system-ui,sans-serif;max-width:980px;margin:auto;padding:22px}
h1{font-size:25px;margin-bottom:6px}h2{font-size:18px;margin:0 0 12px}
.muted,small{color:var(--muted)}
.panel,.result{background:var(--panel);border:1px solid var(--line);border-radius:11px;padding:16px;margin:14px 0}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr));gap:12px}
label{display:block;font-weight:600;color:#dce2e9}
input,textarea,select{display:block;width:100%;margin-top:7px;background:#14171c;color:#fff;border:1px solid #525c6a;border-radius:7px;padding:10px;font:14px ui-monospace,monospace}
textarea{min-height:145px;resize:vertical}
button{background:var(--accent);color:#17191d;border:0;border-radius:7px;padding:10px 15px;font-weight:750;cursor:pointer;margin:8px 7px 0 0}
button.secondary{background:#37414e;color:#eef1f5}
button:disabled{opacity:.45;cursor:not-allowed}
.status{padding:10px;border-radius:8px;background:#171b21;margin-top:12px;color:#dce2e9}
pre{white-space:pre-wrap;overflow-wrap:anywhere;font-size:12px;max-height:620px;overflow:auto;background:#14171c;padding:12px;border-radius:7px}
.result h3{margin:0 0 8px;font-size:15px}
.result-meta{color:var(--muted);font-size:13px;margin-bottom:10px;overflow-wrap:anywhere}
.credential-overlay{position:fixed;inset:0;z-index:10000;display:flex;align-items:center;justify-content:center;padding:18px;background:rgba(5,8,12,.88);backdrop-filter:blur(5px)}
.credential-overlay[hidden]{display:none}
.credential-card{width:min(100%,520px);background:#20252d;border:1px solid #596575;border-radius:14px;padding:24px;box-shadow:0 20px 70px rgba(0,0,0,.55)}
.credential-card h2{font-size:21px;margin:0 0 8px}
.credential-card p{color:#b9c3cf;line-height:1.45}
.credential-card label{margin-top:14px}
.credential-card button{width:100%;margin-top:18px}
.credential-status{min-height:22px;color:#ffb6a9!important;font-size:13px}
@media(max-width:600px){body{padding:12px}.panel,.result{padding:12px}h1{font-size:21px}}
</style>
</head>
<body>
<div class="credential-overlay" id="credentialGate" role="dialog" aria-modal="true" aria-labelledby="credentialTitle">
 <div class="credential-card">
  <h2 id="credentialTitle">Identifiants Scamalytics</h2>
  <p>Entre ton username, ta clé API et le nœud associé à ton compte. Les identifiants sont gardés uniquement en mémoire côté serveur pendant 8 heures maximum, ou jusqu'au redémarrage du service.</p>
  <form id="credentialForm" autocomplete="off">
   <label>Username Scamalytics<input id="scamUsername" name="username" autocomplete="off" required maxlength="200" spellcheck="false"></label>
   <label>Clé API Scamalytics<input id="scamApiKey" name="api_key" type="password" autocomplete="new-password" required maxlength="500"></label>
   <label>Nœud associé à ton compte<select id="scamNode" name="node"><option value="api12">Europe — api12</option><option value="api11">États-Unis — api11</option></select></label>
   <p class="muted">La clé n'est pas enregistrée dans le navigateur, GitHub ou les variables Render. Cette fenêtre réapparaît à chaque nouvelle ouverture du site.</p>
   <button id="saveCredentials" type="submit">Valider</button>
   <p class="credential-status" id="credentialStatus" role="status"></p>
  </form>
 </div>
</div>

<h1>Interrogation Scamalytics</h1>
<p class="muted">Le site récupère l'IP de sortie de chaque proxy, interroge Scamalytics et affiche le corps de réponse original. Aucun score maison, aucune interprétation ni modification des champs renvoyés.</p>

<div class="panel">
 <div class="grid">
  <label>Mode API
   <select id="testmode">
    <option value="test">Test — quota de test Scamalytics</option>
    <option value="live">Live — consomme des crédits</option>
   </select>
  </label>
  <label>Protocole proxy
   <select id="protocol"><option value="http">HTTP</option><option value="socks5">SOCKS5</option></select>
  </label>
  <label>Port par défaut — facultatif
   <input id="defaultport" inputmode="numeric" placeholder="Vide = port requis dans chaque ligne">
  </label>
 </div>
 <label>Liste de proxies — une ligne par proxy
  <textarea id="proxies" placeholder="username:password@host:port&#10;host:port:username:password"></textarea>
 </label>
 <p class="muted">Une ligne = une connexion au proxy, une IP de sortie observée et une requête Scamalytics. Les identifiants des proxies ne sont pas inclus dans le fichier de résultat.</p>
 <button id="run">Interroger Scamalytics</button>
 <button class="secondary" id="save" disabled>Enregistrer les réponses brutes (JSON)</button>
 <div class="status" id="status" role="status">En attente.</div>
</div>

<div class="panel">
 <h2>Réponses API brutes</h2>
 <p class="muted">Chaque bloc ci-dessous affiche le corps reçu de Scamalytics. Le fichier JSON conserve aussi ce corps dans le champ scamalytics_raw_body, sans le réécrire.</p>
 <div id="results"></div>
 <details>
  <summary>Voir le fichier JSON complet avant enregistrement</summary>
  <pre id="raw"></pre>
 </details>
</div>

<script>
"use strict";
const $=id=>document.getElementById(id);
let reports=[];

$("credentialForm").addEventListener("submit",async event=>{
 event.preventDefault();
 const username=$("scamUsername").value.trim();
 const apiKey=$("scamApiKey").value.trim();
 const node=$("scamNode").value;
 if(!username||!apiKey){$("credentialStatus").textContent="Renseigne les deux champs Scamalytics.";return;}
 const submit=$("saveCredentials");
 submit.disabled=true;
 $("credentialStatus").textContent="Configuration en cours…";
 try{
  const response=await fetch("/configure",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({username:username,api_key:apiKey,node:node})});
  const body=await response.json();
  if(!response.ok||body.error)throw new Error(body.error||("Erreur HTTP "+response.status));
  $("scamUsername").value="";
  $("scamApiKey").value="";
  $("credentialGate").hidden=true;
  $("credentialStatus").textContent="";
 }catch(error){
  $("credentialStatus").textContent=error.message;
 }finally{
  submit.disabled=false;
 }
});

function showCredentialGate(message){
 $("credentialGate").hidden=false;
 $("credentialStatus").textContent=message||"";
 $("scamUsername").focus();
}

function download(name,data,type){
 const blob=new Blob([data],{type:type});
 const url=URL.createObjectURL(blob);
 const a=document.createElement("a");
 a.href=url;
 a.download=name;
 a.click();
 setTimeout(()=>URL.revokeObjectURL(url),1000);
}

function renderResult(index,item){
 const card=document.createElement("section");
 card.className="result";
 const heading=document.createElement("h3");
 heading.textContent="Résultat "+index+" — "+(item.exit_ip||"IP indisponible");
 card.appendChild(heading);

 const meta=document.createElement("div");
 meta.className="result-meta";
 if(item.error){
  meta.textContent="Erreur : "+item.error;
 }else{
  meta.textContent=(item.proxy_endpoint||"Proxy")+" · "+(item.protocol||"")+" · HTTP Scamalytics "+(item.scamalytics_http_status??"inconnu")+" · "+(item.connection_latency_ms??"—")+" ms";
 }
 card.appendChild(meta);

 const body=document.createElement("pre");
 body.textContent=item.scamalytics_raw_body!==undefined?item.scamalytics_raw_body:(item.error||"Aucun corps de réponse reçu.");
 card.appendChild(body);
 $("results").appendChild(card);
}

$("run").onclick=async()=>{
 const lines=$("proxies").value.split(/\r?\n/).map(x=>x.trim()).filter(Boolean);
 if(!lines.length){$("status").textContent="Ajoute une liste de proxies.";return;}
 if(lines.length>5000){$("status").textContent="Maximum autorisé : 5 000 lignes par lancement.";return;}

 reports=[];
 $("results").textContent="";
 $("raw").textContent="";
 $("save").disabled=true;
 $("run").disabled=true;

 let errors=0;
 for(let i=0;i<lines.length;i++){
  $("status").textContent="Requête "+(i+1)+"/"+lines.length+"…";
  try{
   const response=await fetch("/check",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({
    line:lines[i],
    protocol:$("protocol").value,
    default_port:$("defaultport").value.trim(),
    test_mode:$("testmode").value==="test"
   })});
   const body=await response.json();
   if(response.status===401&&body.error&&body.error.indexOf("Session Scamalytics")>=0){
    showCredentialGate(body.error);
    throw new Error(body.error);
   }
   if(!response.ok||body.error)throw new Error(body.error||("Erreur HTTP "+response.status));
   const item={number:i+1};
   Object.assign(item,body.report);
   reports.push(item);
   renderResult(i+1,item);
  }catch(error){
   errors++;
   const item={number:i+1,error:error.message};
   reports.push(item);
   renderResult(i+1,item);
  }
  $("raw").textContent=JSON.stringify(reports,null,2);
 }
 $("status").textContent="Terminé : "+reports.length+" résultat(s), "+errors+" erreur(s).";
 $("save").disabled=reports.length===0;
 $("run").disabled=false;
};

$("save").onclick=()=>{
 if(!reports.length)return;
 download("scamalytics-raw-responses.json",JSON.stringify(reports,null,2),"application/json;charset=utf-8");
};
</script>
</body>
</html>"""


class Handler(BaseHTTPRequestHandler):
    def send_body(self, body, content_type="application/json; charset=utf-8", status=200, extra_headers=None):
        raw = body.encode("utf-8") if isinstance(body, str) else json.dumps(body, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        for name, value in (extra_headers or {}).items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(raw)

    def authorized(self):
        if not APP_PASSWORD:
            return True
        try:
            auth_type, encoded = self.headers.get("Authorization", "").split(" ", 1)
            if auth_type.lower() != "basic":
                raise ValueError("Basic authentication required")
            supplied = base64.b64decode(encoded, validate=True).decode("utf-8").split(":", 1)[1]
        except Exception:
            supplied = ""
        if hmac.compare_digest(supplied, APP_PASSWORD):
            return True
        self.send_response(401)
        self.send_header("WWW-Authenticate", 'Basic realm="Proxy diagnostics"')
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        return False

    def do_GET(self):
        # Render health checks do not send Basic Auth credentials.
        # Keep this minimal liveness endpoint public so deploys can pass health checks.
        request_path = urllib.parse.urlsplit(self.path).path
        normalized_path = request_path.rstrip("/") or "/"
        if normalized_path == "/health":
            return self.send_body({"status": "ok"})
        if not self.authorized():
            return
        if normalized_path == "/favicon.ico":
            self.send_response(204)
            self.send_header("Cache-Control", "public, max-age=86400")
            self.end_headers()
            return
        # The app is a single-page interface. Serve it for the homepage and
        # common browser entry paths (including trailing slashes/query strings)
        # instead of returning a JSON 404 to a browser navigation.
        self.send_body(PAGE, "text/html; charset=utf-8")

    def do_POST(self):
        if not self.authorized():
            return

        request_path = urllib.parse.urlsplit(self.path).path.rstrip("/") or "/"
        if request_path not in ("/configure", "/check"):
            return self.send_body({"error": "Not found"}, status=404)

        origin = self.headers.get("Origin")
        if origin:
            host_header = self.headers.get("Host", "")
            if urllib.parse.urlsplit(origin).netloc.casefold() != host_header.casefold():
                return self.send_body({"error": "Origine de requête refusée"}, status=403)
        if self.headers.get("Content-Type", "").split(";", 1)[0].strip().lower() != "application/json":
            return self.send_body({"error": "Content-Type doit être application/json"}, status=415)

        try:
            length = int(self.headers.get("Content-Length", "0"))
            if not 0 < length <= MAX_REQUEST_BYTES:
                raise ValueError("Taille de requête invalide")
            payload = json.loads(self.rfile.read(length))
            if not isinstance(payload, dict):
                raise ValueError("Le corps JSON doit être un objet.")

            if request_path == "/configure":
                username = (payload.get("username") or "").strip()
                api_key = (payload.get("api_key") or "").strip()
                node = (payload.get("node") or "").strip()
                if not username or not api_key:
                    raise ValueError("Username et clé API Scamalytics obligatoires.")
                if len(username) > 200 or len(api_key) > 500:
                    raise ValueError("Identifiants Scamalytics trop longs.")
                if node not in ("api11", "api12"):
                    raise ValueError("Choisis le nœud API associé à ton compte : api12 ou api11.")
                token = create_scamalytics_session(username, api_key, node)
                cookie = (
                    f"scamalytics_session={token}; Max-Age={SESSION_TTL_SECONDS}; "
                    "Path=/; HttpOnly; Secure; SameSite=Strict"
                )
                return self.send_body(
                    {"configured": True, "expires_in_seconds": SESSION_TTL_SECONDS},
                    status=200,
                    extra_headers={"Set-Cookie": cookie},
                )

            credentials = get_scamalytics_session(self.headers.get("Cookie", ""))
            if not credentials:
                return self.send_body(
                    {"error": "Session Scamalytics absente ou expirée. Renseigne à nouveau tes identifiants."},
                    status=401,
                )
            report = diagnose(payload, api_credentials=credentials)
            self.send_body({"report": report})
        except UpstreamError as exc:
            self.send_body({"error": str(exc)}, status=502)
        except (ValueError, OSError, KeyError, TypeError) as exc:
            self.send_body({"error": str(exc)}, status=400)
        except Exception:
            self.send_body({"error": "Erreur interne pendant le diagnostic"}, status=500)

    def log_message(self, *_):
        return


if __name__ == "__main__":
    if HOST in ("0.0.0.0", "::", "::0") and not APP_PASSWORD:
        raise SystemExit("APP_PASSWORD est obligatoire lorsque le serveur écoute sur une interface publique.")
    if not 1 <= PORT <= 65535:
        raise SystemExit("PORT doit être compris entre 1 et 65535.")
    print(f"Diagnostic proxies démarré sur {HOST}:{PORT}", flush=True)
    ThreadingHTTPServer((HOST, PORT), Handler).serve_forever()
