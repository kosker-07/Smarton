"""Only explicit owner-local bootstrap/fresh/verify; no customer process."""
import os, sys
from pathlib import Path
BASE=Path(__file__).resolve().parent
if len(sys.argv)!=2 or sys.argv[1] not in ('bootstrap','fresh','verify'):
    raise SystemExit('Explicit local operator phase required')
mode=sys.argv[1]
script='local-bootstrap-075.py' if mode=='bootstrap' else 'local-operator-074.py'
args=[sys.executable,str(BASE/script)]+([] if mode=='bootstrap' else [mode])
os.execv(sys.executable,args)
