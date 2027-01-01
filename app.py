#!/usr/bin/env python3
"""Vérification Scamalytics, puis Claude Haiku (OpenRouter) lit les rapports et juge chaque proxy."""
import base64, hmac, ipaddress, json, os, re, socket, struct
import urllib.error, urllib.parse, urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT = int(os.environ.get("PORT", 8765))
MDP = os.environ["APP_PASSWORD"]
MODELE = "anthropic/claude-haiku-5.5"
ECHO = "api.ipify.org"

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
        else:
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
    ipaddress.ip_address(ip)
    return ip

def appel(req, service):
    try:
        with urllib.request.urlopen(req, timeout=120) as r:
            return json.load(r)
    except urllib.error.HTTPError as e:
        raise OSError(f"{service} HTTP {e.code} (vérifie la clé et les crédits)")

def propre(v):
    return None if str(v).startswith("PREMIUM") or v == "" else v

def verifier(cfg):
    parts = cfg["ligne"].strip().split(":", 3)
    host, port, user, mdp = (parts + ["", "", ""])[:4]
    ip = ip_publique(host)
    if cfg["mode"] != "direct":
        ip = ip_sortie(ip, int(port), user, mdp, cfg["mode"])
    url = "https://%s.scamalytics.com/v3/%s?%s" % (
        "api11" if cfg["node"] == "api11" else "api12",
        urllib.parse.quote(cfg["user"], safe=""),
        urllib.parse.urlencode({"key": cfg["key"], "ip": ip}))
    data = appel(urllib.request.Request(url, headers={"User-Agent": "verif-proxies"}), "Scamalytics")
    s = data.get("scamalytics", {})
    if s.get("status") != "ok":
        raise OSError(s.get("error", "erreur Scamalytics"))
    ext = data.get("external_datasources", {})
    f = s.get("scamalytics_proxy", {})
    mm = ext.get("maxmind_geolite2", {})
    return {"ip": ip, "score": s.get("scamalytics_score"), "risque": s.get("scamalytics_risk"),
            "residentiel": f.get("is_resproxy"), "datacenter": f.get("is_datacenter"), "vpn": f.get("is_vpn"),
            "liste_noire": s.get("is_blacklisted_external"),
            "operateur": propre(mm.get("as_name")), "pays": propre(mm.get("ip_country_code")),
            "connexion": propre(ext.get("dbip", {}).get("connection_type")),
            "usage": propre(ext.get("ip2proxy_lite", {}).get("usage_type"))}

CONSIGNE = """Tu juges des proxies selon la demande de l'utilisateur, à partir de leurs rapports.
null signifie inconnu : ne devine jamais un résidentiel ou un type de connexion.
Le nom de l'opérateur peut servir d'indice (hébergeur ou opérateur télécom), dis alors que c'est un indice.
Réponds seulement en JSON : {"avis":[{"n":numéro,"ok":true, false ou null si les données ne permettent pas de décider,"raison":"très courte, en français"}]}
Donne exactement un avis par proxy."""

def trier(cfg):
    cle = os.environ.get("OPENROUTER_KEY")
    if not cle:
        raise OSError("OPENROUTER_KEY absente sur Render")
    recu = "Demande : " + cfg["prompt"][:2000] + "\nRapports : " + json.dumps(cfg["rows"], ensure_ascii=False)
    corps = {"model": MODELE, "messages": [{"role": "system", "content": CONSIGNE}, {"role": "user", "content": recu}]}
    req = urllib.request.Request("https://openrouter.ai/api/v1/chat/completions", json.dumps(corps).encode(),
                                 {"Authorization": "Bearer " + cle, "Content-Type": "application/json"})
    texte = appel(req, "OpenRouter")["choices"][0]["message"]["content"]
    return {"avis": json.loads(re.search(r"\{.*\}", texte, re.S).group())["avis"], "recu": recu}

PAGE = """<!doctype html><html lang="fr"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>Vérif proxies</title>
<style>
:root{color-scheme:dark}
body{background:#191815;color:#f3f0e8;font:16px system-ui,sans-serif;max-width:860px;margin:auto;padding:20px}
label{display:block;border:2px solid #f5b32f;border-radius:10px;padding:8px 12px;margin:10px 0;font-weight:700}
input,textarea,select{display:block;box-sizing:border-box;width:100%;margin-top:4px;background:transparent;border:0;color:#ecd39a;font:15px ui-monospace,monospace}
option{background:#191815}
button{background:#d9714a;color:#fff;border:0;border-radius:8px;padding:10px 18px;font:700 16px system-ui;margin:4px 8px 4px 0;cursor:pointer}
#sugg{background:none;border:1px dashed #f5b32f;font-weight:400;font-size:14px;text-align:left}
button:disabled{opacity:.5}
div{overflow-x:auto}table{width:100%;border-collapse:collapse;font-size:14px}td{padding:5px;border-bottom:1px solid #444;vertical-align:top}
pre{white-space:pre-wrap;word-break:break-all;font-size:12px}
</style>
<h1>Vérificateur de proxies</h1>
<label>Username Scamalytics<input id="user" autocomplete="off"></label>
<label>Clé API Scamalytics<input id="key" type="password" autocomplete="off"></label>
<label>Serveur<select id="node"><option value="api12">api12 (Europe)</option><option value="api11">api11 (États-Unis)</option></select></label>
<label>Type de proxy<select id="mode"><option value="socks5">SOCKS5</option><option value="http">HTTP</option><option value="direct">Tester seulement l'IP écrite</option></select></label>
<label>Liste (ip:port:user:motdepasse)<textarea id="liste" rows="7"></textarea></label>
<label>Ton prompt<textarea id="prompt" rows="4" placeholder="Écris ce que tu veux faire avec la liste"></textarea></label>
<button id="sugg">Suggestion : retire les faux proxies mobiles et ceux signalés comme résidentiels.</button><br>
<button id="go">Lancer</button><button id="copie">Copier les proxies gardés</button>
<p id="etat" role="status"></p><div><table id="res"></table></div>
<details><summary>Voir exactement ce que l'IA a reçu</summary><pre id="recu"></pre></details>
<script>
const $=id=>document.getElementById(id);let gardes=[];
$("sugg").onclick=()=>$("prompt").value="Retire les faux proxies mobiles et ceux signalés comme résidentiels.";
const post=async(url,data)=>{try{return await(await fetch(url,{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(data)})).json()}catch(e){return{erreur:"le serveur ne répond pas"}}};
$("go").onclick=async()=>{
  const lignes=$("liste").value.split("\\n").map(l=>l.trim()).filter(Boolean),prompt=$("prompt").value.trim();
  if(!$("user").value||!$("key").value||!lignes.length){$("etat").textContent="Remplis le username, la clé et la liste.";return}
  $("go").disabled=true;gardes=[];$("res").textContent="";$("recu").textContent="";
  const cfg={user:$("user").value.trim(),key:$("key").value.trim(),node:$("node").value,mode:$("mode").value};
  const rapports=[],cases=[];let suivant=0,fini=0,stop="";
  lignes.forEach((l,i)=>{const tr=$("res").insertRow();cases[i]=[0,1,2].map(()=>tr.insertCell());cases[i][0].textContent=(i+1)+". "+l.split(":").slice(0,2).join(":")});
  const travail=async()=>{
    while(suivant<lignes.length&&!stop){
      const i=suivant++,r=await post("/check",{...cfg,ligne:lignes[i]});
      if(r.erreur){cases[i][1].textContent="erreur";cases[i][2].textContent=r.erreur;if(/Scamalytics HTTP 401|credits/.test(r.erreur))stop=r.erreur}
      else{rapports.push({n:i+1,...r});cases[i][1].textContent="testé";cases[i][2].textContent=Object.entries(r).map(([k,v])=>k+" : "+(v??"inconnu")).join(", ")}
      $("etat").textContent=`${++fini} sur ${lignes.length} testés…`;
    }
  };
  await Promise.all([1,2,3,4,5].map(travail));
  rapports.sort((a,b)=>a.n-b.n);
  let ok=rapports.map(r=>r.n),doute=0,panne=stop;
  if(prompt){
    ok=[];
    for(let d=0;d<rapports.length;d+=50){
      $("etat").textContent=`L'IA lit les rapports ${d+1} à ${Math.min(d+50,rapports.length)}…`;
      const paquet=rapports.slice(d,d+50),t=await post("/trier",{prompt,rows:paquet});
      if(t.erreur)panne=t.erreur;else $("recu").textContent+=t.recu+"\\n\\n";
      for(const r of paquet){
        const a=t.avis?.find(x=>x.n===r.n),v=a?.ok===true?"gardé":a?.ok===false?"retiré":"à vérifier";
        if(v==="gardé")ok.push(r.n);if(v==="à vérifier")doute++;
        cases[r.n-1][1].textContent=v;
        cases[r.n-1][2].textContent=(a?.raison||"pas d'avis de l'IA")+" | "+cases[r.n-1][2].textContent;
      }
    }
  }
  gardes=ok.map(n=>lignes[n-1]);
  $("etat").textContent=`${panne?"Problème : "+panne+". ":""}${gardes.length} gardé(s), ${doute} à vérifier.`;$("go").disabled=false;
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
            mdp = base64.b64decode(self.headers.get("Authorization", "")[6:]).split(b":", 1)[1]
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
            rep = trier(cfg) if self.path == "/trier" else verifier(cfg)
        except Exception as e:
            rep = {"erreur": str(e)}
        self.envoyer(json.dumps(rep), "application/json")

    def log_message(self, *args):
        pass

if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", PORT), App).serve_forever()
