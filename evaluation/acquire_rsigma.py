"""Acquire the pinned independent detection-engine binary; raw binary excluded from review."""
from pathlib import Path
import requests,zipfile,hashlib
P=Path(__file__).resolve().parents[1]/'datasets/raw/phase19'
url='https://github.com/timescale/rsigma/releases/download/v0.28.0/rsigma-x86_64-pc-windows-msvc.zip'
expected='d75c8ae871dd5e3bddf974b26f373b58eac1a1f8fa88684e577e8385b8a203ea'
body=requests.get(url,timeout=120).content;assert hashlib.sha256(body).hexdigest()==expected
archive=P/'rsigma-x86_64-pc-windows-msvc.zip';archive.write_bytes(body)
with zipfile.ZipFile(archive) as z:(P/'rsigma.exe').write_bytes(z.read('rsigma.exe'))
assert hashlib.sha256((P/'rsigma.exe').read_bytes()).hexdigest()=='9db87a4e0813f85831d774cdfe9e3158145ca5749a2265f75c793a91bde3edcc'
