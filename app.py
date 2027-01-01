#!/usr/bin/env python3
"""Diagnostic réseau de proxies et rapports Scamalytics v3. Sans service d'IA."""
import base64, csv, hmac, io, ipaddress, json, os, re, socket, struct, time
import urllib.parse, urllib.request, urllib.error
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT = int(os.getenv("PORT", "8765"))
APP_PASSWORD = os.getenv("APP_PASSWORD", "")
ECHO_HOST = "api.ipify.org"

def parse_proxy(line, default_port=""):
    line = re.sub(r"^(https?|socks5h?)://", "", line.strip(), flags=re.I)
    if "@" in line:
        left, right = line.rsplit("@", 1)
        # Formats acceptés : user:password@host:port et host:port@user:password
        l_host, l_sep, l_port = left.rpartition(":")
        r_host, r_sep, r_port = right.rpartition(":")
        if l_sep and l_port.isdigit() and r_sep:
            host, port = l_host, int(l_port)
            user, password = right.split(":", 1)
        elif l_sep and r_sep and r_port.isdigit():
            user, password = left.split(":", 1)
            host, port = r_host, int(r_port)
        else:
            raise ValueError("Format attendu : user:password@host:port ou host:port@user:password")
    else:
        parts = line.split(":", 3)
        if len(parts) != 4:
            raise ValueError("Format attendu : user:password@host:port ou host:port:user:password")
        host, port, user, password = parts
    if not port and default_port:
        port = default_port
    if not host or not user or not password or not str(port).isdigit() or not 1 <= int(port) <= 65535:
        raise ValueError("Hôte, identifiants ou port invalide. Indique le port exact du fournisseur.")
    return host, int(port), user, password

def read_exact(sock, n):
    out = b""
    while len(out) < n:
        part = sock.recv(n-len(out))
        if not part: raise OSError("Connexion interrompue")
        out += part
    return out

def exit_ip(host, port, user, password, protocol):
    start = time.perf_counter()
    with socket.create_connection((host, port), timeout=15) as s:
        s.settimeout(15)
        if protocol == "socks5":
            u,p=user.encode(),password.encode()
            s.sendall(b"\x05\x01\x02")
            if read_exact(s,2) != b"\x05\x02": raise OSError("Authentification SOCKS5 non acceptée")
            s.sendall(b"\x01"+bytes([len(u)])+u+bytes([len(p)])+p)
            if read_exact(s,2) != b"\x01\x00": raise OSError("Identifiants SOCKS5 refusés")
            h=ECHO_HOST.encode()
            s.sendall(b"\x05\x01\x00\x03"+bytes([len(h)])+h+struct.pack(">H",80))
            v,r,_,a=read_exact(s,4)
            if v!=5 or r: raise OSError(f"Échec SOCKS5 ({r})")
            if a==1: read_exact(s,4)
            elif a==4: read_exact(s,16)
            elif a==3: read_exact(s,read_exact(s,1)[0])
            else: raise OSError("Réponse SOCKS5 invalide")
            read_exact(s,2)
            s.sendall(f"GET / HTTP/1.1\r\nHost: {ECHO_HOST}\r\nConnection: close\r\n\r\n".encode())
        else:
            token=base64.b64encode(f"{user}:{password}".encode()).decode()
            s.sendall((f"GET http://{ECHO_HOST}/ HTTP/1.1\r\nHost: {ECHO_HOST}\r\nProxy-Authorization: Basic {token}\r\nConnection: close\r\n\r\n").encode())
        data=b""
        while len(data)<8192:
            part=s.recv(2048)
            if not part: break
            data+=part
    head,_,body=data.partition(b"\r\n\r\n")
    if b" 200 " not in head.split(b"\r\n",1)[0]: raise OSError("Réponse proxy invalide : "+head[:100].decode("latin1","replace"))
    ip=body.decode("ascii","ignore").strip()
    ipaddress.ip_address(ip)
    return ip, round((time.perf_counter()-start)*1000,1)

def api_json(url):
    req=urllib.request.Request(url,headers={"User-Agent":"proxy-network-diagnostics/1.0"})
    try:
        with urllib.request.urlopen(req,timeout=30) as r: return json.load(r)
    except urllib.error.HTTPError as e:
        raise OSError(f"Scamalytics HTTP {e.code}: {e.read(500).decode('utf8','replace')}") from e

def check_scam(ip, username, key, node, test):
    if node not in ("api11","api12"):
        raise ValueError("Nœud Scamalytics invalide")
    q = {"key": key, "ip": ip}
    if test:
        q["test"] = "1"
    url = f"https://{node}.scamalytics.com/v3/{urllib.parse.quote(username, safe='')}?{urllib.parse.urlencode(q)}"
    data = api_json(url)
    scam = data.get("scamalytics") or {}
    if scam.get("status") != "ok":
        raise OSError(scam.get("error", "Réponse Scamalytics invalide"))

    ext = data.get("external_datasources") or {}
    proxy = scam.get("scamalytics_proxy") or {}
    ip2lite = ext.get("ip2proxy_lite") or {}
    ip2full = ext.get("ip2proxy") or {}
    maxmind = ext.get("maxmind_geolite2") or {}
    ipinfo = ext.get("ipinfo") or {}
    dbip = ext.get("dbip") or {}
    firehol = ext.get("firehol") or {}
    ipsum = ext.get("ipsum") or {}
    spamhaus = ext.get("spamhaus_drop") or {}
    x4b = ext.get("x4bnet") or {}
    google = ext.get("google") or {}
    aws = ext.get("amazon_aws") or {}
    apple = ext.get("apple_icloud_private_relay") or {}
    residential = ext.get("residential_proxy_DBI") or {}

    def val(source, field):
        value = source.get(field) if isinstance(source, dict) else None
        if value is None or value == "":
            return None
        if isinstance(value, str) and value.startswith("PREMIUM FIELD"):
            return None
        return value

    # Keep the complete original response so no API fields are silently discarded.
    report = {
        "ip": scam.get("ip", ip),
        "score": scam.get("scamalytics_score"),
        "risque": scam.get("scamalytics_risk"),
        "scamalytics_isp_score": scam.get("scamalytics_isp_score"),
        "scamalytics_isp_risk": scam.get("scamalytics_isp_risk"),
        "isp": val(scam, "scamalytics_isp"),
        "organisation": val(scam, "scamalytics_org"),
        "is_datacenter": proxy.get("is_datacenter"),
        "is_vpn": proxy.get("is_vpn"),
        "is_resproxy": proxy.get("is_resproxy"),
        "is_icloud_private_relay": proxy.get("is_apple_icloud_private_relay"),
        "is_amazon_aws": proxy.get("is_amazon_aws"),
        "is_google": proxy.get("is_google"),
        "blacklisted_external": scam.get("is_blacklisted_external"),
        "ip2proxy_lite_type": val(ip2lite, "proxy_type"),
        "ip2proxy_lite_usage_type": val(ip2lite, "usage_type"),
        "ip2proxy_lite_blacklisted": ip2lite.get("ip_blacklisted"),
        "ip2proxy_lite_blacklist_type": val(ip2lite, "ip_blacklist_type"),
        "ip2proxy_lite_provider": val(ip2lite, "ip_provider"),
        "ip2proxy_lite_last_seen": val(ip2lite, "proxy_last_seen"),
        "ip2proxy_premium_type": val(ip2full, "proxy_type"),
        "firehol_blacklisted_30d": firehol.get("ip_blacklisted_30"),
        "firehol_blacklisted_1d": firehol.get("ip_blacklisted_1day"),
        "firehol_is_proxy": firehol.get("is_proxy"),
        "ipsum_blacklisted": ipsum.get("ip_blacklisted"),
        "ipsum_blacklist_count": ipsum.get("num_blacklists"),
        "spamhaus_blacklisted": spamhaus.get("ip_blacklisted"),
        "x4bnet_is_vpn": x4b.get("is_vpn"),
        "x4bnet_is_datacenter": x4b.get("is_datacenter"),
        "is_tor": x4b.get("is_tor"),
        "spambot": x4b.get("is_blacklisted_spambot"),
        "bot_operamini": x4b.get("is_bot_operamini"),
        "bot_semrush": x4b.get("is_bot_semrush"),
        "google_general": google.get("is_google_general"),
        "googlebot": google.get("is_googlebot"),
        "google_special_crawler": google.get("is_special_crawler"),
        "google_user_triggered_fetcher": google.get("is_user_triggered_fetcher"),
        "google_cloud": google.get("is_google_cloud"),
        "amazon_aws_data": aws.get("data"),
        "icloud_private_relay_data": apple.get("data"),
        "country": (val(maxmind, "ip_country_name") or val(ipinfo, "ip_country_name")
                    or val(ip2lite, "ip_country_name") or val(dbip, "ip_country_name")),
        "country_code": (val(maxmind, "ip_country_code") or val(ipinfo, "ip_country_code")
                         or val(ip2lite, "ip_country_code") or val(dbip, "ip_country_code")),
        "region": val(maxmind, "ip_state_name") or val(dbip, "ip_state_name"),
        "district": val(maxmind, "ip_district_name") or val(ip2lite, "ip_district_name") or val(dbip, "ip_district_name"),
        "city": val(maxmind, "ip_city") or val(ip2lite, "ip_city") or val(dbip, "ip_city"),
        "postal_code": val(maxmind, "ip_postcode") or val(dbip, "ip_postcode"),
        "geolocation": val(maxmind, "ip_geolocation") or val(dbip, "ip_geolocation"),
        "timezone": val(maxmind, "ip_time_zone"),
        "location_accuracy_km": val(maxmind, "ip_location_accuracy_km"),
        "asn": val(maxmind, "asn") or val(ipinfo, "asn") or val(ip2lite, "asn"),
        "as_name": val(maxmind, "as_name") or val(ipinfo, "as_name") or val(ip2lite, "as_name"),
        "ip_range_from": val(ipinfo, "ip_range_from"),
        "ip_range_to": val(ipinfo, "ip_range_to"),
        "connection_type": val(dbip, "connection_type"),
        "dbip_isp": val(dbip, "isp_name"),
        "dbip_org": val(dbip, "org_name"),
        "dbip_history_monthly": dbip.get("history_monthly"),
        "residential_proxy_is_resproxy": residential.get("is_resproxy"),
        "residential_proxy_score": val(residential, "score"),
        "residential_proxy_type": val(residential, "proxy_type"),
        "residential_proxy_is_datacenter": residential.get("is_datacenter"),
        "residential_proxy_provider": val(residential, "last_proxy_provider"),
        "residential_proxy_first_seen": val(residential, "first_seen_at"),
        "residential_proxy_last_seen": val(residential, "last_seen_at"),
        "residential_proxy_days_seen": val(residential, "num_days_seen"),
        "scamalytics_url": scam.get("scamalytics_url"),
        "credits": scam.get("credits"),
        "credits_remaining": (scam.get("credits") or {}).get("remaining"),
        "api_mode": scam.get("mode"),
        "api_exec": scam.get("exec"),
        "scamalytics_raw_response": data,
    }
    return report

def diagnose(c):
    host,port,user,pw=parse_proxy(c.get("line",""),c.get("default_port",""))
    protocol=c.get("protocol","http")
    if protocol not in ("http","socks5"): raise ValueError("Protocole invalide")
    tries=[]; errors=[]
    for _ in range(3):
        try: tries.append(exit_ip(host,port,user,pw,protocol))
        except Exception as e: errors.append(str(e))
    if not tries: raise OSError(errors[-1])
    ips=sorted({x[0] for x in tries}); ip=tries[-1][0]
    report=check_scam(ip,c["scamalytics_username"],c["scamalytics_key"],c.get("node","api12"),bool(c.get("test_mode")))
    score=report.get("score"); signals=[]
    if isinstance(score,(int,float)) and score>=60: signals.append("Score de risque élevé ou très élevé")
    elif isinstance(score,(int,float)) and score>=20: signals.append("Score de risque moyen")
    for field,label in (
        ("is_datacenter","Datacenter Scamalytics"),
        ("is_vpn","VPN Scamalytics"),
        ("is_tor","Tor x4bnet"),
        ("blacklisted_external","Liste noire externe Scamalytics"),
        ("spambot","Spambot x4bnet"),
        ("spamhaus_blacklisted","Spamhaus DROP"),
        ("ip2proxy_lite_blacklisted","Liste noire IP2Proxy Lite"),
        ("ipsum_blacklisted","Liste noire IPsum"),
        ("firehol_blacklisted_30d","Liste noire FireHOL (30 jours)"),
        ("firehol_blacklisted_1d","Liste noire FireHOL (1 jour)"),
        ("firehol_is_proxy","Proxy référencé par FireHOL"),
        ("is_amazon_aws","Infrastructure Amazon AWS"),
        ("google_cloud","Infrastructure Google Cloud"),
        ("is_icloud_private_relay","Apple iCloud Private Relay"),
    ):
        if report.get(field) is True:
            signals.append(label+" signalé")
    if report.get("ip2proxy_lite_type") == "PUB":
        signals.append("Proxy public répertorié par IP2Proxy Lite")
    if report.get("ip2proxy_premium_type") not in (None, "", "0", 0):
        signals.append("Type proxy répertorié par IP2Proxy Premium")
    if len(ips)>1: signals.append("IP de sortie variable pendant les tests")
    report.update({"proxy_endpoint":f"{host}:{port}","protocol":protocol,"connection_attempts":len(tries),
      "connection_success_rate":len(tries)/3,"latency_avg_ms":round(sum(x[1] for x in tries)/len(tries),1),
      "exit_ips_observed":ips,"connection_errors":errors,"diagnostic":"À examiner" if signals else ("Données insuffisantes" if score is None else "Aucun signal négatif majeur dans les données reçues"),
      "signaux":signals})
    return report

class Handler(BaseHTTPRequestHandler):
    def auth(self):
        if not APP_PASSWORD: return True
        try: supplied=base64.b64decode(self.headers.get("Authorization","").split(" ",1)[1]).decode().split(":",1)[1]
        except Exception: supplied=""
        if hmac.compare_digest(supplied,APP_PASSWORD): return True
        self.send_response(401); self.send_header("WWW-Authenticate",'Basic realm="Proxy diagnostics"'); self.end_headers(); return False
    def send(self,obj,status=200,ctype="application/json; charset=utf-8"):
        b=obj.encode() if isinstance(obj,str) else json.dumps(obj,ensure_ascii=False).encode()
        self.send_response(status); self.send_header("Content-Type",ctype); self.send_header("Content-Length",str(len(b))); self.send_header("Cache-Control","no-store"); self.end_headers(); self.wfile.write(b)
    def do_GET(self):
        if not self.auth(): return
        if self.path!="/": return self.send({"error":"Not found"},404)
        self.send(PAGE,ctype="text/html; charset=utf-8")
    def do_POST(self):
        if not self.auth(): return
        if self.path!="/check": return self.send({"error":"Not found"},404)
        try:
            n=int(self.headers.get("Content-Length","0"))
            if not 0<n<=20000: raise ValueError("Taille de requête invalide")
            c=json.loads(self.rfile.read(n)); self.send({"report":diagnose(c)})
        except Exception as e: self.send({"error":str(e)},400)
    def log_message(self,*a): pass

PAGE = """<!doctype html><html lang="fr"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Diagnostic proxies</title>
<style>body{background:#17191d;color:#eef1f5;font:15px system-ui;max-width:1000px;margin:auto;padding:22px}input,textarea,select{display:block;width:100%;box-sizing:border-box;margin:6px 0 12px;padding:9px;background:#222;color:white;border:1px solid #59616d;border-radius:6px}textarea{height:150px}button{padding:10px 15px;margin:6px;background:#e5a13b;border:0;border-radius:6px;font-weight:bold}pre{white-space:pre-wrap;overflow-wrap:anywhere}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:10px}</style>
<h1>Diagnostic de proxies</h1><p>Tests de connexion et rapports Scamalytics. Aucun service d'IA externe. Un résultat ne garantit pas l'acceptation par un site tiers.</p>
<div class="grid"><label>Username Scamalytics<input id="u"></label><label>Clé API Scamalytics<input id="k" type="password"></label><label>Nœud API<select id="node"><option value="api12">Europe (api12)</option><option value="api11">États-Unis (api11)</option></select></label><label>Protocole<select id="proto"><option>http</option><option>socks5</option></select></label><label>Port par défaut (facultatif)<input id="port"></label><label>Mode API<select id="test"><option value="0">Live (consomme des crédits)</option><option value="1">Test (quota limité)</option></select></label></div>
<label>Proxies — un par ligne<textarea id="lines" placeholder="user:password@host:port"></textarea></label><button id="go">Lancer les tests</button><button id="json" disabled>Exporter JSON</button><button id="csv" disabled>Exporter CSV</button><p id="status">En attente.</p><pre id="out"></pre>
<script>
let rows=[];const $=x=>document.getElementById(x);
function dl(name,data,type){let a=document.createElement('a'),u=URL.createObjectURL(new Blob([data],{type}));a.href=u;a.download=name;a.click();URL.revokeObjectURL(u)}
$('go').onclick=async()=>{let lines=$('lines').value.split(/\r?\n/).map(x=>x.trim()).filter(Boolean);if(!lines.length||!$('u').value||!$('k').value){$('status').textContent='Ajoute les proxies et les identifiants Scamalytics.';return}rows=[];$('go').disabled=true;
for(let i=0;i<lines.length;i++){$('status').textContent='Analyse '+(i+1)+'/'+lines.length;try{let r=await fetch('/check',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({line:lines[i],protocol:$('proto').value,default_port:$('port').value,scamalytics_username:$('u').value,scamalytics_key:$('k').value,node:$('node').value,test_mode:$('test').value==='1'})});let d=await r.json();if(!r.ok)throw Error(d.error);rows.push({number:i+1,...d.report})}catch(e){rows.push({number:i+1,error:e.message,diagnostic:'Erreur'})}}
$('out').textContent=JSON.stringify(rows,null,2);$('status').textContent='Terminé : '+rows.length+' proxy(s).';$('json').disabled=$('csv').disabled=false;$('go').disabled=false};
$('json').onclick=()=>dl('proxy-diagnostics.json',JSON.stringify(rows,null,2),'application/json');
$('csv').onclick=()=>{let keys=[...new Set(rows.flatMap(x=>Object.keys(x)))],q=x=>'"'+String(x??'').replaceAll('"','""')+'"';dl('proxy-diagnostics.csv',[keys.map(q).join(','),...rows.map(r=>keys.map(k=>q(typeof r[k]==='object'?JSON.stringify(r[k]):r[k])).join(','))].join('\n'),'text/csv')};
</script></html>"""

if __name__=="__main__":
    if not APP_PASSWORD: print("AVERTISSEMENT : définis APP_PASSWORD avant d'exposer le serveur sur Internet.")
    ThreadingHTTPServer(("0.0.0.0",PORT),Handler).serve_forever()
