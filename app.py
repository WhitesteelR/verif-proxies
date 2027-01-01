#!/usr/bin/env python3
"""Vérificateur de proxies avec l'API Scamalytics v3. Version web : mot de passe dans APP_PASSWORD."""
import base64, hmac, ipaddress, json, os, socket, struct
import urllib.error, urllib.parse, urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT = int(os.environ.get("PORT", 8765))
MDP = os.environ["APP_PASSWORD"]
ECHO = "api.ipify.org"  # service qui renvoie l'IP de sortie

def lire(s, n):
    data = b""
    while len(data) < n:
        bloc = s.recv(n - len(data))
        if not bloc:
            raise OSError("connexion coupée")
        data += bloc
    return data

def ip_publique(host):
    ip = socket.gethostbyname(host)
    if not ipaddress.ip_address(ip).is_global:
        raise OSError("adresse privée ou réservée refusée")
    return ip

def ip_sortie(host, port, user, mdp, mode):
    with socket.create_connection((host, port), timeout=12) as s:
        if mode == "socks5":
            u, p = user.encode(), mdp.encode()
            s.sendall(b"\x05\x01\x02" if u else b"\x05\x01\x00")
            methode = lire(s, 2)[1]
            if methode == 2:
                s.sendall(b"\x01" + bytes([len(u)]) + u + bytes([len(p)]) + p)
                if lire(s, 2)[1] != 0:
                    raise OSError("identifiants du proxy refusés")
            elif methode != 0:
                raise OSError("méthode SOCKS5 refusée")
            s.sendall(b"\x05\x01\x00\x03" + bytes([len(ECHO)]) + ECHO.encode() + struct.pack(">H", 80))
            rep = lire(s, 4)
            if rep[1] != 0:
                raise OSError("le proxy refuse la connexion")
            taille = {1: 4, 4: 16}.get(rep[3]) or lire(s, 1)[0]
            lire(s, taille + 2)
            chemin, auth = "/", ""
        else:  # proxy HTTP
            chemin = f"http://{ECHO}/"
            jeton = base64.b64encode(f"{user}:{mdp}".encode()).decode()
            auth = f"Proxy-Authorization: Basic {jeton}\r\n" if user else ""
        s.sendall(f"GET {chemin} HTTP/1.1\r\nHost: {ECHO}\r\n{auth}Connection: close\r\n\r\n".encode())
        rep = b""
        while len(rep) < 8192 and (bloc := s.recv(1024)):
            rep += bloc
    tete, _, corps = rep.partition(b"\r\n\r\n")
    if b" 200 " not in tete.split(b"\r\n")[0]:
        raise OSError("réponse du proxy refusée")
    ip = corps.decode().strip()
    socket.inet_pton(socket.AF_INET6 if ":" in ip else socket.AF_INET, ip)
    return ip

def scamalytics(cfg, ip):
    url = "https://%s.scamalytics.com/v3/%s?%s" % (
        "api11" if cfg["node"] == "api11" else "api12",
        urllib.parse.quote(cfg["user"], safe=""),
        urllib.parse.urlencode({"key": cfg["key"], "ip": ip}))
    req = urllib.request.Request(url, headers={"User-Agent": "verif-proxies"})
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            data = json.load(r)
    except urllib.error.HTTPError as e:
        raise OSError(f"Scamalytics HTTP {e.code} (vérifie username, clé et serveur)")
    if data.get("scamalytics", {}).get("status") != "ok":
        raise OSError(data.get("scamalytics", {}).get("error", "erreur Scamalytics"))
    return data

def classer(data):
    s = data["scamalytics"]
    ext = data.get("external_datasources", {})
    flags = s.get("scamalytics_proxy", {})
    dbi = ext.get("residential_proxy_DBI", {})
    conn = str(ext.get("dbip", {}).get("connection_type") or "").lower()
    usage = str(ext.get("ip2proxy_lite", {}).get("usage_type") or "").upper()
    if flags.get("is_resproxy") is True or dbi.get("proxy_type") == "residential":
        return "retiré", "signalé résidentiel"
    if flags.get("is_datacenter") or flags.get("is_vpn"):
        return "retiré", "faux mobile : datacenter ou VPN"
    if conn in ("cable", "dsl", "fttx", "dialup", "isdn"):
        return "retiré", f"faux mobile : connexion {conn}"
    if flags.get("is_resproxy") is None:
        return "à vérifier", "résidentiel non testé (offre sans Premium)"
    if "MOB" in usage or conn in ("wireless", "cellular"):
        return "gardé", "indice mobile : " + (conn or usage)
    return "à vérifier", "aucun indice mobile"

def verifier(cfg):
    parts = cfg["ligne"].strip().split(":", 3)
    host, port, user, mdp = (parts + ["", "", ""])[:4]
    if cfg["mode"] == "direct":
        ip = ip_publique(host)
    else:
        ip = ip_sortie(ip_publique(host), int(port), user, mdp, cfg["mode"])
    data = scamalytics(cfg, ip)
    verdict, raison = classer(data)
    return {"ip": ip, "score": data["scamalytics"].get("scamalytics_score"),
            "verdict": verdict, "raison": raison}

PAGE = """<!doctype html><html lang="fr"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>Vérif proxies</title>
<style>
:root{color-scheme:dark}
body{background:#191815;color:#f3f0e8;font:16px system-ui,sans-serif;max-width:860px;margin:auto;padding:20px}
label{display:block;border:2px solid #f5b32f;border-radius:10px;padding:8px 12px;margin:10px 0;font-weight:700}
input,textarea,select{display:block;box-sizing:border-box;width:100%;margin-top:4px;background:transparent;border:0;color:#ecd39a;font:15px ui-monospace,monospace}
option{background:#191815}
button{background:#d9714a;color:#fff;border:0;border-radius:8px;padding:10px 18px;font:700 16px system-ui;margin:4px 8px 4px 0;cursor:pointer}
button:disabled{opacity:.5}
div{overflow-x:auto}table{width:100%;border-collapse:collapse;font-size:14px}td{padding:5px;border-bottom:1px solid #444}
</style>
<h1>Vérificateur de proxies</h1>
<label>Username Scamalytics<input id="user" autocomplete="off"></label>
<label>Clé API<input id="key" type="password" autocomplete="off"></label>
<label>Serveur de ton compte<select id="node"><option value="api12">api12 (Europe)</option><option value="api11">api11 (États-Unis)</option></select></label>
<label>Type de proxy<select id="mode"><option value="socks5">SOCKS5 : teste l'IP de sortie</option><option value="http">HTTP : teste l'IP de sortie</option><option value="direct">Tester seulement l'IP écrite dans la liste</option></select></label>
<label>Liste (ip:port:user:motdepasse, une par ligne)<textarea id="liste" rows="8"></textarea></label>
<button id="go">Vérifier la liste</button><button id="copie">Copier les proxies gardés</button>
<p id="etat" role="status"></p><div><table id="res"></table></div>
<script>
const $=id=>document.getElementById(id);let gardes=[];
$("go").onclick=async()=>{
  const lignes=$("liste").value.split("\\n").map(l=>l.trim()).filter(Boolean);
  if(!$("user").value||!$("key").value||!lignes.length){$("etat").textContent="Remplis le username, la clé et la liste.";return}
  $("go").disabled=true;gardes=[];$("res").textContent="";
  for(let i=0;i<lignes.length;i++){
    $("etat").textContent=`Vérification ${i+1} sur ${lignes.length}…`;
    let r;
    try{r=await(await fetch("/check",{method:"POST",headers:{"Content-Type":"application/json"},
      body:JSON.stringify({user:$("user").value.trim(),key:$("key").value.trim(),node:$("node").value,mode:$("mode").value,ligne:lignes[i]})})).json()}
    catch(e){r={erreur:"le serveur ne répond pas"}}
    if(r.verdict==="gardé")gardes.push(lignes[i]);
    const tr=$("res").insertRow();
    for(const v of [lignes[i].split(":").slice(0,2).join(":"),r.ip||"",r.score??"",r.verdict||"erreur",r.raison||r.erreur])tr.insertCell().textContent=v;
    if(r.erreur&&r.erreur.startsWith("Scamalytics HTTP 401"))break;
  }
  $("etat").textContent=`Terminé : ${gardes.length} proxy(s) gardé(s).`;$("go").disabled=false;
};
$("copie").onclick=()=>navigator.clipboard.writeText(gardes.join("\\n")).then(()=>$("etat").textContent=`${gardes.length} proxy(s) copié(s).`);
</script></html>"""

class App(BaseHTTPRequestHandler):
    def envoyer(self, corps, type_, code=200):
        self.send_response(code)
        self.send_header("Content-Type", type_ + "; charset=utf-8")
        self.end_headers()
        self.wfile.write(corps.encode())

    def autorise(self):
        try:
            brut = base64.b64decode(self.headers.get("Authorization", "")[6:])
            mdp = brut.split(b":", 1)[1]
        except Exception:
            mdp = b""
        if hmac.compare_digest(mdp, MDP.encode()):
            return True
        self.send_response(401)
        self.send_header("WWW-Authenticate", 'Basic realm="verif", charset="UTF-8"')
        self.end_headers()
        return False

    def do_GET(self):
        if self.autorise():
            self.envoyer(PAGE, "text/html")

    def do_POST(self):
        if not self.autorise():
            return
        if self.headers.get("Content-Type") != "application/json":
            return self.envoyer("{}", "application/json", 403)
        try:
            cfg = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            rep = verifier(cfg)
        except Exception as e:
            rep = {"erreur": str(e)}
        self.envoyer(json.dumps(rep), "application/json")

    def log_message(self, *args):
        pass

if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", PORT), App).serve_forever()
