#!/usr/bin/env python3
import base64, hashlib, json, os, pathlib, re, subprocess, sys, tempfile, urllib.request
home=pathlib.Path.home()
version=sys.argv[1]
if not re.fullmatch(r"[0-9]{1,4}\.[0-9]{1,4}",version): sys.exit("Versione non valida")
token=subprocess.check_output(["/usr/bin/security","find-generic-password","-a",os.environ["USER"],"-s","JARVIS-GITHUB-TOKEN","-w"],text=True).strip()
def req(path,body=None):
    url="https://api.github.com/repos/jacoporossi02-oss/jarvis-updates/contents/"+path
    if body is None: url+="?ref=main"
    with urllib.request.urlopen(urllib.request.Request(url,data=None if body is None else json.dumps(body).encode(),headers={"Authorization":"Bearer "+token,"Accept":"application/vnd.github+json","Content-Type":"application/json"},method="GET" if body is None else "PUT"),timeout=30) as r: return json.load(r)
def read(entry): return base64.b64decode(entry["content"])
package="packages/"+version+".json"
signature="packages/"+version+".sig.b64"
raw=read(req(package))
sig=base64.b64decode(read(req(signature)).strip(),validate=True)
with tempfile.TemporaryDirectory() as d:
    p=pathlib.Path(d)/"package"; p.write_bytes(raw)
    s=pathlib.Path(d)/"signature"; s.write_bytes(sig)
    subprocess.run(["/usr/bin/openssl","dgst","-sha256","-verify",str(home/".jarvis/security/public.pem"),"-signature",str(s),str(p)],check=True)
payload=json.loads(raw)
current=req("stable.json")
old=json.loads(read(current))
names={"main.swift","build.command"}
if payload["version"]!=version or set(payload["files"])!=names or set(payload["previous"])!=names: sys.exit("Manifest non valido")
if old["schema"]!=1 or old["channel"]!="stable" or old["status"]!="available": sys.exit("Canale non valido")
if tuple(map(int,version.split(".")))<=tuple(map(int,old["version"].split("."))): sys.exit("Versione non superiore")
prior=json.loads(read(req("packages/"+old["version"]+".json")))
for n in names:
    f=payload["files"][n]
    if hashlib.sha256(base64.b64decode(f["data"],validate=True)).hexdigest()!=f["sha256"] or payload["previous"][n]!=prior["files"][n]["sha256"]: sys.exit("Integrita o compatibilita non valida: "+n)
print("Attivazione:",old["version"],"->",version,"SHA256:",hashlib.sha256(raw).hexdigest())
if input("Autorizzi l'attivazione? (SI/NO): ").strip().upper()!="SI": sys.exit("Annullato")
if read(req(package))!=raw or base64.b64decode(read(req(signature)).strip(),validate=True)!=sig: sys.exit("Pacchetto remoto cambiato")
manifest={"schema":1,"channel":"stable","version":version,"status":"available","package":package,"signature":signature}
data=(json.dumps(manifest,indent=2)+"\n").encode()
req("stable.json",{"message":"Activate JARVIS "+version,"content":base64.b64encode(data).decode(),"sha":current["sha"],"branch":"main"})
if read(req("stable.json"))!=data: sys.exit("Verifica finale fallita")
print("JARVIS: VERSIONE ATTIVATA",version)
