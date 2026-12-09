"""Repeat selected synthetic local studies without overwriting source files."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import importlib.util
ROOT = Path(__file__).resolve().parent

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--document-state',action='store_true',help='also rerun optional Ed25519 fixture')
    a=p.parse_args()
    if not __debug__:p.error('run without -O')
    if a.document_state and importlib.util.find_spec('cryptography') is None:
        p.error('document-state replay needs cryptography')
    expected=json.loads((ROOT/'local_expected.json').read_text())
    studies={'sqlite_conformance':('run.py','audit.py')}
    if a.document_state:studies['document_state']=('experiment.py','audit.py','extension.py','extension_audit.py')
    result={}
    with tempfile.TemporaryDirectory() as temp:
        for name,scripts in studies.items():
            folder=Path(temp)/name
            shutil.copytree(ROOT/name,folder,ignore=shutil.ignore_patterns('__pycache__'))
            (folder/'evidence').mkdir()
            for script in scripts:subprocess.run([sys.executable,script],cwd=folder,check=True,capture_output=True,timeout=180)
            entries={k:v for k,v in expected.items() if k.startswith(name+'/')}
            for rel,want in entries.items():
                if hashlib.sha256((Path(temp)/rel).read_bytes()).hexdigest()!=want:raise ValueError('record mismatch: '+rel)
            summary=json.loads((folder/'evidence/summary.json').read_text())
            result[name]=dict(matching_files=len(entries),summary=summary if name=='document_state' else {k:summary[k] for k in ('rows','dev','holdout','totals')})
    print(json.dumps(result,indent=2,sort_keys=True))
if __name__=='__main__':main()
