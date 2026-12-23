"""Sign requested native game manifest only, without executing or publishing a game."""
import base64, json, os, sys, tempfile, subprocess, hashlib
from pathlib import Path
from signer import wire, openssl, BASE
from native_manifest import SCOPE, validate_manifest, verify

def sign(raw,key_encoded,anchor,current):
    validate_manifest(raw)
    if not key_encoded or len(key_encoded)>16000:
        raise ValueError('Missing signing key')
    key=base64.b64decode(key_encoded,validate=True)
    with tempfile.TemporaryDirectory(prefix='bq-native-key-') as name:
        d=Path(name);priv=d/'key.der';pub=d/'public.pem';sigpath=d/'check.sig'
        with os.fdopen(os.open(priv,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600),'wb') as f:f.write(key)
        pub.write_bytes(openssl('pkey','-inform','DER','-in',priv,'-pubout'))
        for m in (anchor,current):
            sigpath.write_bytes(base64.b64decode(m['signature'],validate=True))
            if sigpath.stat().st_size!=384:raise ValueError('Bad key size')
            openssl('dgst','-sha256','-verify',pub,'-signature',sigpath,data=wire(m['release']))
        sig=openssl('dgst','-sha256','-sign',priv,'-keyform','DER',data=SCOPE+raw)
        verify(raw,sig)
    return {'format':'bajtquest-native-windows-1','manifest_sha256':hashlib.sha256(raw).hexdigest(),'signature':base64.b64encode(sig).decode('ascii')}

def main():
    rp=Path('.bajtquest/native-request.json')
    if rp.stat().st_size>1024*1024:raise ValueError('Request too large')
    raw=rp.read_bytes()
    current=json.loads(Path('latest.json').read_text(encoding='utf-8'))
    anchor=json.loads(subprocess.check_output(['git','show',BASE+':latest.json'],stderr=subprocess.DEVNULL))
    result=sign(raw,os.environ.get('BAJTQUEST_SIGNING_KEY'),anchor,current)
    Path('.bajtquest/native-signed.json').write_text(json.dumps(result,indent=2)+'\n',encoding='utf-8')
    print('Signed validated native manifest; update channel unchanged.')
if __name__=='__main__':
    try:main()
    except Exception:
        print('Native signing stopped. Check manifest and configured key.',file=sys.stderr)
        sys.exit(1)
