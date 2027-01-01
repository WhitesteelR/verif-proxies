#!/usr/bin/env python3
"""Vérification Scamalytics + règles tirées d'un prompt libre (Claude Haiku via OpenRouter)."""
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
        with urllib.request.urlopen(req, timeout=60) as r:
            return json.load(r)
    except urllib.error.HTTPError as e:
        raise OSError(f"{service} HTTP {e.code} (vérifie la clé et les crédits)")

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
    conn = ext.get("dbip", {}).get("connection_type")
    return {"ip": ip, "score": s.get("scamalytics_score"),
            "residentiel": f.get("is_resproxy"), "datacenter": f.get("is_datacenter"), "vpn": f.get("is_vpn"),
            "connexion": None if str(conn).startswith("PREMIUM") else conn,
            "usage": ext.get("ip2proxy_lite", {}).get("usage_type"),
            "pays": ext.get("maxmind_geolite2", {}).get("ip_country_code")}

CONSIGNE = """Transforme la demande de tri de proxies en JSON, sans rien d'autre. Clés, toutes facultatives :
"exclure": liste parmi "residentiel","datacenter","vpn"
"score_max": nombre (garder score <= score_max), "score_min": nombre
"pays": codes ISO à garder, "pays_exclus": codes ISO à retirer
"retirer_faux_mobiles": true (retire datacenter, vpn et connexions fixes)
"mobiles_confirmes_seulement": true (ne garde que ceux avec un indice mobile)
"non_compris": phrase en français sur toute partie impossible avec ces clés.
N'ajoute aucune règle que la demande ne contient pas."""

def regles(cfg):
    cle = os.environ.get("OPENROUTER_KEY")
    if not cle:
        raise OSError("OPENROUTER_KEY absente sur Render")
    corps = {"model": MODELE, "messages": [{"role": "system", "content": CONSIGNE},
             {"role": "user", "content": cfg["prompt"][:2000]}]}
    req = urllib.request.Request("https://openrouter.ai/api/v1/chat/completions", json.dumps(corps).encode(),
                                 {"Authorization": "Bearer " + cle, "Content-Type": "application/json"})
    texte = appel(req, "OpenRouter")["choices"][0]["message"]["content"]
    return {"regles": json.loads(re.search(r"\{.*\}", texte, re.S).group())}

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
div{overflow-x:auto}table{width:100%;border-collapse:collapse;font-size:14px}td{padding:5px;border-bottom:1px solid #444}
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
<p id="compris"></p><p id="etat" role="status"></p><div><table id="res"></table></div>
<script>
const $=id=>document.getElementById(id);let gardes=[];
$("sugg").onclick=()=>$("prompt").value="Retire les faux proxies mobiles et ceux signalés comme résidentiels.";
const post=async(url,data)=>{try{return await(await fetch(url,{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(data)})).json()}catch(e){return{erreur:"le serveur ne répond pas"}}};
const oui=v=>v===true?"oui":v===false?"non":"?";
function juger(r,g){
  const ex=[...(g.exclure||[])],fixe=["cable","dsl","fttx","dialup","isdn"].includes(r.connexion);
  const mobile=String(r.usage).includes("MOB")||["wireless","cellular"].includes(r.connexion);
  if(g.retirer_faux_mobiles){if(fixe)return"retiré";ex.push("datacenter","vpn")}
  if(ex.some(k=>r[k]===true))return"retiré";
  if(g.score_max!=null&&r.score>g.score_max||g.score_min!=null&&r.score<g.score_min)return"retiré";
  if(g.pays?.length&&r.pays&&!g.pays.includes(r.pays)||g.pays_exclus?.includes(r.pays))return"retiré";
  if(ex.some(k=>r[k]==null)||(g.pays?.length||g.pays_exclus?.length)&&!r.pays)return"à vérifier";
  if((g.score_max!=null||g.score_min!=null)&&r.score==null)return"à vérifier";
  if(g.mobiles_confirmes_seulement&&!mobile)return"à vérifier";
  return"gardé";
}
$("go").onclick=async()=>{
  const lignes=$("liste").value.split("\\n").map(l=>l.trim()).filter(Boolean),prompt=$("prompt").value.trim();
  if(!$("user").value||!$("key").value||!lignes.length){$("etat").textContent="Remplis le username, la clé et la liste.";return}
  $("go").disabled=true;gardes=[];$("res").textContent="";$("compris").textContent="";
  let g={};
  if(prompt){
    $("etat").textContent="Lecture de ton prompt…";
    const t=await post("/regles",{prompt});
    if(t.erreur){$("etat").textContent=t.erreur;$("go").disabled=false;return}
    g=t.regles;$("compris").textContent="Règles comprises : "+JSON.stringify(g);
  }
  const cfg={user:$("user").value.trim(),key:$("key").value.trim(),node:$("node").value,mode:$("mode").value};
  const ajoute=c=>{const tr=$("res").insertRow();for(const v of c)tr.insertCell().textContent=v};
  ajoute(["N°","Proxy","IP de sortie","Score","Résidentiel","Pays","Résultat"]);
  const ok=[];let suivant=0,fini=0,stop="",doute=0,erreurs=0;
  const travail=async()=>{
    while(suivant<lignes.length&&!stop){
      const i=suivant++,nom=lignes[i].split(":").slice(0,2).join(":");
      const r=await post("/check",{...cfg,ligne:lignes[i]});
      if(r.erreur){erreurs++;ajoute([i+1,nom,"","","","",r.erreur]);if(/Scamalytics HTTP 401|credits/.test(r.erreur))stop=r.erreur}
      else{const v=juger(r,g);if(v==="gardé")ok.push(i);if(v==="à vérifier")doute++;ajoute([i+1,nom,r.ip,r.score,oui(r.residentiel),r.pays||"?",v])}
      gardes=[...ok].sort((a,b)=>a-b).map(n=>lignes[n]);
      $("etat").textContent=`${++fini} sur ${lignes.length} testés, ${ok.length} gardés…`;
    }
  };
  await Promise.all([1,2,3,4,5].map(travail));
  $("etat").textContent=`${stop?"Arrêté : "+stop:"Terminé"}. ${gardes.length} gardé(s), ${doute} à vérifier, ${erreurs} erreur(s).`;$("go").disabled=false;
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
            rep = regles(cfg) if self.path == "/regles" else verifier(cfg)
        except Exception as e:
            rep = {"erreur": str(e)}
        self.envoyer(json.dumps(rep), "application/json")

    def log_message(self, *args):
        pass

if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", PORT), App).serve_forever()
