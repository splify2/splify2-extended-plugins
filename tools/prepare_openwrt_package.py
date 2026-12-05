#!/usr/bin/env python3
"""Export a private build snapshot into an SDK; no .git or credentials copied."""
import argparse,hashlib,json,shutil,subprocess
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
def prepare(sdk):
 if not (sdk/'include/package.mk').is_file():raise ValueError('OpenWrt SDK required')
 dst=sdk/'package/recheck'
 if dst.exists():raise ValueError('package/recheck already exists; choose a fresh SDK export')
 dst.mkdir();shutil.copy2(ROOT/'integration/openwrt/Makefile',dst/'Makefile')
 source=dst/'source';source.mkdir();shutil.copy2(ROOT/'Makefile',source/'Makefile')
 for folder in ('src','vendor'):shutil.copytree(ROOT/folder,source/folder)
 files=dst/'files';files.mkdir()
 for name in ('steer-recheck','example.conf','COPYING'):shutil.copy2(ROOT/'integration/steer'/name,files/name)
 for name in ('recheck-wan-event','96-recheck','wan.map.example'):shutil.copy2(ROOT/'integration/openwrt'/name,files/name)
 revision=subprocess.check_output(['git','-C',str(ROOT),'rev-parse','HEAD'],text=True).strip()
 manifest={'revision':revision,'dirty':bool(subprocess.check_output(['git','-C',str(ROOT),'status','--porcelain'],text=True).strip()),'package':str(dst),'files_sha256':{str(p.relative_to(dst)):hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(dst.rglob('*')) if p.is_file()}}
 (dst/'source-manifest.json').write_text(json.dumps(manifest,indent=2)+'\n');print(json.dumps({k:v for k,v in manifest.items() if k!='files_sha256'}))
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--sdk',type=Path,required=True);a=p.parse_args();prepare(a.sdk.resolve())
