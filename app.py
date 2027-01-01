#!/usr/bin/env python3
"""Test de proxies (connexion, vitesse, rotation), rapport Scamalytics complet, avis de Claude Haiku."""
import base64, hmac, ipaddress, json, os, re, socket, struct, time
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
    try:
        ip = socket.gethostbyname(host)
    except OSError:
        raise OSError("serveur introuvable (vérifie le format de la ligne)")
    if not ipaddress.ip_address(ip).is_global:
        raise OSError("adresse privée ou réservée refusée")
    return ip

def decouper(ligne):
    """Accepte user:mdp@serveur:port, serveur:port@user:mdp et serveur:port:user:mdp."""
    l = re.sub(r"^\w+://", "", ligne.strip())
    if "@" in l:
        a, b = l.rsplit("@", 1)
        if not re.fullmatch(r"[^:]+:\d+", b):
            a, b = l.split("@", 1)
            a, b = b, a
        user, _, mdp = a.partition(":")
        host, _, port = b.partition(":")
    else:
        host, port, user, mdp = (l.split(":", 3) + ["", "", ""])[:4]
    if not port.isdigit():
        raise OSError("port manquant : ajoute-le après le serveur (ex. serveur.com:823)")
    return host, int(port), user, mdp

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
    statut = tete.split(b"\r\n")[0]
    if b" 200 " not in statut:
        raise OSError("le proxy répond : " + (statut.decode(errors="replace")[:60] or "rien"))
    ip = corps.decode().strip()
    ipaddress.ip_address(ip)
    return ip

def tester(ligne, mode):
    host, port, user, mdp = decouper(ligne)
    serveur = ip_publique(host)
    modes = ["http", "socks5"] if mode == "auto" else [mode]
    ips, temps, erreur = [], [], None
    for essai in range(3):
        for m in list(modes):
            debut = time.time()
            try:
                ips.append(ip_sortie(serveur, port, user, mdp, m))
                temps.append(time.time() - debut)
                modes = [m]
                break
            except (OSError, ValueError) as e:
                erreur = str(e)
        if not ips:
            raise OSError("proxy inutilisable : " + erreur)
    return f"{host}:{port}", ips[0], {"protocole": modes[0], "essais_reussis": f"{len(ips)}/3",
        "temps_moyen_s": round(sum(temps) / len(temps), 1), "ip_differentes": len(set(ips))}

def appel(req, service):
    try:
        with urllib.request.urlopen(req, timeout=120) as r:
            return json.load(r)
    except urllib.error.HTTPError as e:
        raise OSError(f"{service} HTTP {e.code} (vérifie la clé et les crédits)")

def propre(v):
    return None if v == "" or str(v).startswith("PREMIUM") else v

def verifier(cfg):
    if cfg["mode"] == "direct":
        l = re.sub(r"^\w+://", "", cfg["ligne"].strip()).split("@")[-1]
        nom = l.split(":")[0]
        ip, mesures = ip_publique(nom), {}
    else:
        nom, ip, mesures = tester(cfg["ligne"], cfg["mode"])
    url = "https://%s.scamalytics.com/v3/%s?%s" % (
        "api11" if cfg["node"] == "api11" else "api12",
        urllib.parse.quote(cfg["user"], safe=""),
        urllib.parse.urlencode({"key": cfg["key"], "ip": ip}))
    data = appel(urllib.request.Request(url, headers={"User-Agent": "verif-proxies"}), "Scamalytics")
    s = data.get("scamalytics", {})
    if s.get("status") != "ok":
        raise OSError(s.get("error", "erreur Scamalytics"))
    e = data.get("external_datasources", {})
    g = lambda source, champ: propre(e.get(source, {}).get(champ))
    f = s.get("scamalytics_proxy", {})
    r = {"ip": ip, **mesures, "score": s.get("scamalytics_score"), "risque": s.get("scamalytics_risk"),
         "score_operateur": s.get("scamalytics_isp_score"),
         "operateur": g("maxmind_geolite2", "as_name"), "pays": g("maxmind_geolite2", "ip_country_code"),
         "ville": g("maxmind_geolite2", "ip_city"), "connexion": g("dbip", "connection_type"),
         "usage": g("ip2proxy_lite", "usage_type"), "residentiel": f.get("is_resproxy"),
         "datacenter": bool(f.get("is_datacenter") or g("x4bnet", "is_datacenter")),
         "vpn": bool(f.get("is_vpn") or g("x4bnet", "is_vpn")), "tor": g("x4bnet", "is_tor"),
         "proxy_public": bool(g("firehol", "is_proxy") or g("ip2proxy_lite", "proxy_type") == "PUB"),
         "liste_noire": bool(s.get("is_blacklisted_external") or g("spamhaus_drop", "ip_blacklisted")),
         "nb_listes_noires": g("ipsum", "num_blacklists"), "spambot": g("x4bnet", "is_blacklisted_spambot")}
    alertes = [t for k, t in (("datacenter", "datacenter"), ("vpn", "VPN"), ("tor", "Tor"),
               ("proxy_public", "proxy public connu"), ("liste_noire", "liste noire"), ("spambot", "spam"),
               ("residentiel", "proxy résidentiel détecté")) if r[k]]
    if (r["score"] or 0) >= 20:
        alertes.append(f"score {r['score']}")
    if mesures.get("ip_differentes", 1) > 1:
        alertes.append("l'IP change à chaque connexion")
    return {"proxy": nom, "alertes": alertes, "rapport": r}

CONSIGNE = """Tu juges des proxies selon la demande de l'utilisateur, à partir de leurs rapports.
null signifie inconnu : ne devine jamais un résidentiel ou un type de connexion.
Le nom de l'opérateur est un indice, pas une preuve.
Réponds seulement en JSON : {"avis":[{"n":numéro,"ok":true, false ou null si on ne peut pas décider,"raison":"très courte, en français"}]}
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
body{background:#191815;color:#f3f0e8;font:16px system-ui,sans-serif;max-width:900px;margin:auto;padding:20px}
label{display:block;border:2px solid #f5b32f;border-radius:10px;padding:8px 12px;margin:10px 0;font-weight:700}
input,textarea,select{display:block;box-sizing:border-box;width:100%;margin-top:4px;background:transparent;border:0;color:#ecd39a;font:15px ui-monospace,monospace}
option{background:#191815}
button{background:#d9714a;color:#fff;border:0;border-radius:8px;padding:10px 18px;font:700 16px system-ui;margin:4px 8px 4px 0;cursor:pointer}
#sugg{background:none;border:1px dashed #f5b32f;font-weight:400;font-size:14px;text-align:left}
button:disabled{opacity:.5}
div{overflow-x:auto}table{width:100%;border-collapse:collapse;font-size:14px}td{padding:6px;border-bottom:1px solid #444;vertical-align:top}
pre{white-space:pre-wrap;word-break:break-all;font-size:12px}
</style>
<h1>Vérificateur de proxies</h1>
<label>Username Scamalytics<input id="user" autocomplete="off"></label>
<label>Clé API Scamalytics<input id="key" type="password" autocomplete="off"></label>
<label>Serveur Scamalytics<select id="node"><option value="api12">api12 (Europe)</option><option value="api11">api11 (États-Unis)</option></select></label>
<label>Type de proxy<select id="mode"><option value="auto">Automatique</option><option value="http">HTTP</option><option value="socks5">SOCKS5</option><option value="direct">Tester seulement l'IP écrite</option></select></label>
<label>Liste (user:motdepasse@serveur:port ou serveur:port:user:motdepasse)<textarea id="liste" rows="7"></textarea></label>
<label>Ton prompt<textarea id="prompt" rows="4" placeholder="Écris ce que tu veux faire avec la liste"></textarea></label>
<button id="sugg">Suggestion : garde seulement les proxies propres (sans alerte), stables et rapides.</button><br>
<button id="go">Lancer</button><button id="copie">Copier les proxies gardés</button>
<p id="etat" role="status"></p><div><table id="res"></table></div>
<details><summary>Voir exactement ce que l'IA a reçu</summary><pre id="recu"></pre></details>
<script>
const $=id=>document.getElementById(id);let gardes=[];
$("sugg").onclick=()=>$("prompt").value="Garde seulement les proxies propres (sans alerte), stables et rapides.";
const post=async(url,data)=>{try{return await(await fetch(url,{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(data)})).json()}catch(e){return{erreur:"le serveur ne répond pas"}}};
$("go").onclick=async()=>{
  const lignes=$("liste").value.split("\\n").map(l=>l.trim()).filter(Boolean),prompt=$("prompt").value.trim();
  if(!$("user").value||!$("key").value||!lignes.length){$("etat").textContent="Remplis le username, la clé et la liste.";return}
  $("go").disabled=true;gardes=[];$("res").textContent="";$("recu").textContent="";
  const cfg={user:$("user").value.trim(),key:$("key").value.trim(),node:$("node").value,mode:$("mode").value};
  const rapports=[],cases=[];let suivant=0,fini=0,stop="";
  lignes.forEach((l,i)=>{const tr=$("res").insertRow();cases[i]=[0,1,2].map(()=>tr.insertCell());cases[i][0].textContent="Proxy "+(i+1)});
  const travail=async()=>{
    while(suivant<lignes.length&&!stop){
      const i=suivant++,r=await post("/check",{...cfg,ligne:lignes[i]});
      if(r.erreur){cases[i][1].textContent="erreur";cases[i][2].textContent=r.erreur;if(/Scamalytics HTTP 401|credits/.test(r.erreur))stop=r.erreur}
      else{rapports.push({n:i+1,alertes:r.alertes,...r.rapport});cases[i][0].textContent+=" : "+r.proxy;cases[i][1].textContent=r.alertes.length?"alertes":"aucune alerte";
        cases[i][2].textContent=(r.alertes.join(", ")||"rien trouvé")+" | "+Object.entries(r.rapport).map(([k,v])=>k+" : "+(v??"inconnu")).join(", ")}
      $("etat").textContent=`${++fini} sur ${lignes.length} testés…`;
    }
  };
  await Promise.all([1,2,3,4,5].map(travail));
  rapports.sort((a,b)=>a.n-b.n);
  let ok=rapports.map(r=>r.n),doute=0,panne=stop;
  if(prompt){
    ok=[];
    for(let d=0;d<rapports.length;d+=50){
      $("etat").textContent="L'IA lit les rapports…";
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
