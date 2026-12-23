"""Validate the scope, RSA signature, and manifest structure for native game publishing."""
import base64, hashlib, hmac, json, os, re, secrets, shutil, tempfile, time
from pathlib import Path, PurePosixPath
from zipfile import ZipFile, BadZipFile, ZIP_STORED
TYPE='native_windows_v1'
FORMAT='bajtquest-native-windows-1'
SCOPE=b'BajtQuest native game v1\n'
MODULUS=int('fec1c7b847dc44003ea03a13fd2f51530bf1818bee5e5765cdf51414bb227f23ba9dd68ae618e147d212729c263a9e9915e92054f3634ff5dc7cd4f014eb71ca83bc96764cb340bd52904bcbf93df9e3a37aa00c1cb56a94a3ca3c5f2ea9f3ed266ec8d4b2042391060bd1d0c27a51bb3ed075c891e0138f3a544e697e11db77181f6e125d8a4bec4c0603149da06071106f8240d5c521b4a8a043a71a73e4fdaed7d5291fbc8c6d1b98fa0fd6e3ac69cac6e4905a1ffa5da39fb6ac14dddec14fcd511394d08ac5d65ed6bb2241ec02d3f9a5dc7845020db0a515d3c9859b25c55794c16819e948ecee83b5273fc733d353c5bf84c4e4e54d7a4774bd8198ae353e7ded05e27ed80ffa90c8b33dd01a9c02dbf7999d21983afa1fe58735b67560246529123800daad7d1ff1f57d1c30e272f50743720eaeee0ee00513466660e18be040877b388783f42b1f64030f4b5981fa87d0eaf975a1c9023aeb30865f39fafdf63d0c164aaff947c80d58c73371861363444591e3e10fe1758044a2ab',16)
MAX_PAYLOAD=1024**3
MAX_EXPANDED=2*1024**3
MAX_MANIFEST=1024**2
MAX_BUNDLE=MAX_PAYLOAD+2*MAX_MANIFEST
SHA=re.compile(r'[a-f0-9]{64}')
NAME=re.compile(r'[A-Za-z0-9._ +()/-]{1,240}')
RESERVED={'CON','PRN','AUX','NUL',*(f'COM{i}' for i in range(1,10)),*(f'LPT{i}' for i in range(1,10))}
DIGEST_INFO=bytes.fromhex('3031300d060960864801650304020105000420')
def valid_id(s):return isinstance(s,str) and SHA.fullmatch(s) is not None
def valid_path(s):
    if not isinstance(s,str) or not NAME.fullmatch(s):return False
    parts=s.split('/')
    return bool(parts) and all(t not in ('','.','..') and t.strip()==t and not t.endswith('.') and t.split('.')[0].upper() not in RESERVED for t in parts)
def parse_unique(raw):
    def pairs(xs):
        a={}
        for k,v in xs:
            if k in a:raise ValueError('Powtórzone pole manifestu.')
            a[k]=v
        return a
    return json.loads(raw,object_pairs_hook=pairs)
def verify(raw,sig,n=MODULUS):
    if len(raw)>MAX_MANIFEST or len(sig)!=384 or n.bit_length()!=3072 or int.from_bytes(sig,'big')>=n:
        raise ValueError('Nieprawidłowy podpis paczki Unreal.')
    h=DIGEST_INFO+hashlib.sha256(SCOPE+raw).digest()
    expect=b'\0\1'+b'\xff'*(384-len(h)-3)+b'\0'+h
    got=pow(int.from_bytes(sig,'big'),65537,n).to_bytes(384,'big')
    if not hmac.compare_digest(got,expect):raise ValueError('Paczka Unreal nie ma podpisu zaufanego wydawcy.')
    return validate_manifest(raw)
def validate_manifest(raw):
    if len(raw)>MAX_MANIFEST:raise ValueError("Manifest too large.")
    m=parse_unique(raw)
    if not isinstance(m,dict) or set(m)!={'format','platform','entry','payload_sha256','payload_size','files','mission','max_score'} or m['format']!=FORMAT or m['platform']!='windows-x64':
        raise ValueError('Nieobsługiwany manifest Unreal.')
    if not valid_id(m['payload_sha256']) or type(m['payload_size']) is not int or not 1<=m['payload_size']<=MAX_PAYLOAD:raise ValueError('Niepoprawny rozmiar lub hash gry.')
    f=m['files']
    if not isinstance(f,list) or not 1<=len(f)<=5000:raise ValueError('Niepoprawna lista plików.')
    seen=set();total=0
    for v in f:
        if not isinstance(v,dict) or set(v)!={'path','size','sha256'} or not valid_path(v['path']) or not valid_id(v['sha256']) or type(v['size']) is not int or not 0<=v['size']<=MAX_EXPANDED:raise ValueError('Nieprawidłowy plik paczki.')
        k=v['path'].casefold()
        if k in seen:raise ValueError('Powtórzona nazwa pliku.')
        seen.add(k);total+=v['size']
    if total>MAX_EXPANDED or any(any('/'.join(n.split('/')[:i]) in seen for i in range(1,len(n.split('/')))) for n in seen):
        raise ValueError('Paczka przekracza limit lub ma sprzeczne ścieżki.')
    if not valid_path(m['entry']) or not m['entry'].lower().endswith('.exe') or m['entry'] not in {x['path'] for x in f}:
        raise ValueError('Niepoprawny program gry.')
    mission=m['mission']
    if not isinstance(mission,dict) or mission.get('game_type')!=TYPE or mission.get('native_pack') or not isinstance(mission.get('phases'),list) or not 1<=len(mission['phases'])<=12 or type(m['max_score']) is not int or not 1<=m['max_score']<=1000:
        raise ValueError('Niepoprawna misja Unreal.')
    return m
