"""Sign one updater manifest without reading, running or publishing its ZIP."""
import base64
import binascii
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

CHANNEL = "bajtquest-teacher-stable-v1"
DOMAIN = b"BajtQuest teacher stable v1\n"
BASE = "3c2c6f0ec69b991f97e5bbd48ef1c3a8ca83821e"
FIELDS = ["channel","file","from","sha256","size","version"]

def ver(v):
    if not isinstance(v,str) or not re.fullmatch(r"[1-9][0-9]{0,2}(?:\.(?:0|[1-9][0-9]{0,2})){1,2}",v):
        raise ValueError("Invalid version format.")
    parts=tuple(map(int,v.split(".")))
    return parts if len(parts)==3 else parts+(0,)

def normalized(obj):
    if not isinstance(obj,dict) or set(obj)!=set(FIELDS) or obj["channel"]!=CHANNEL:
        raise ValueError("Unexpected manifest fields.")
    version=ver(obj["version"])
    digest=obj["sha256"]
    if not isinstance(digest,str) or not re.fullmatch(r"[a-f0-9]{64}",digest):
        raise ValueError("Invalid digest.")
    if obj["file"]!=f"BajtQuest-Nauczyciel-{obj['version']}-{digest[:16]}.zip":
        raise ValueError("Unexpected package name.")
    raw=obj["from"]
    if not isinstance(raw,list) or not 1<=len(raw)<=30:
        raise ValueError("Invalid upgrade predecessors.")
    older=list(map(ver,raw))
    if len(set(older))!=len(older) or not all(item<version for item in older):
        raise ValueError("Invalid upgrade predecessor versions.")
    if type(obj["size"]) is not int or not 1<=obj["size"]<=64*1024*1024:
        raise ValueError("Invalid byte length.")
    return {f:obj[f] for f in FIELDS}

def wire(release):
    return DOMAIN+json.dumps(normalized(release),ensure_ascii=True,separators=(",",":")).encode("ascii")

def openssl(*args,data=None):
    command=subprocess.run(["openssl",*map(str,args)],input=data,capture_output=True,check=True)
    return command.stdout

def sign(request,current,anchor,key_encoded):
    target=normalized(request)
    if ver(target["version"])<=ver(current["release"]["version"]) or current["release"]["version"] not in target["from"]:
        raise ValueError("Request must upgrade the version on the live channel.")
    if not key_encoded or len(key_encoded)>16000:
        raise ValueError("Missing or invalid BAJTQUEST_SIGNING_KEY.")
    key=base64.b64decode(key_encoded,validate=True)
    with tempfile.TemporaryDirectory(prefix="bq-key-") as dirname:
        folder=Path(dirname)
        priv,pub,asig,csig=(folder/x for x in ("key.der","public.pem","anchor.sig","current.sig"))
        with os.fdopen(os.open(priv,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600),"wb") as file:
            file.write(key)
        pub.write_bytes(openssl("pkey","-inform","DER","-in",priv,"-pubout"))
        for manifest,sig in ((anchor,asig),(current,csig)):
            sig.write_bytes(base64.b64decode(manifest["signature"],validate=True))
            if len(sig.read_bytes())!=384:
                raise ValueError("Expected RSA-3072 signature.")
            try:
                openssl("dgst","-sha256","-verify",pub,"-signature",sig,data=wire(manifest["release"]))
            except subprocess.CalledProcessError:
                raise ValueError("The configured key or live manifest does not match the established channel.") from None
        new_sig=openssl("dgst","-sha256","-sign",priv,"-keyform","DER",data=wire(target))
        if len(new_sig)!=384:
            raise ValueError("Unexpected output signature length.")
    return {"release":target,"signature":base64.b64encode(new_sig).decode("ascii")}

def main():
    rp=Path(".bajtquest/release-request.json")
    if rp.stat().st_size>5000:
        raise ValueError("Request too large.")
    request=json.loads(rp.read_text(encoding="utf-8"))
    current=json.loads(Path("latest.json").read_text(encoding="utf-8"))
    anchor=json.loads(subprocess.check_output(["git","show",BASE+":latest.json"],stderr=subprocess.DEVNULL))
    result=sign(request,current,anchor,os.environ.get("BAJTQUEST_SIGNING_KEY"))
    dest=Path(".bajtquest/signed.json")
    dest.write_text(json.dumps(result,indent=2)+"\n",encoding="utf-8")
    print("Signed validated update request; live feed unchanged.",flush=True)

if __name__=="__main__":
    try:
        main()
    except (ValueError, KeyError, OSError, binascii.Error, subprocess.SubprocessError) as error:
        # Never render an exception that may include arbitrary request text or a secret.
        print("Signing stopped. Check the trusted manifest, upgrade version and configured key.",file=sys.stderr)
        sys.exit(1)
