#!/usr/bin/env python3
"""Cross-build pure native checks, then execute the ARM binaries with QEMU."""
import argparse,json,os,shutil,subprocess
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
def check(sdk,qemu,output):
 if output.exists():raise ValueError('output directory must not exist')
 target=sdk/'staging_dir/target-aarch64_cortex-a53_musl'
 cc=next((sdk/'staging_dir').glob('toolchain-aarch64*/bin/aarch64-openwrt-linux-musl-gcc'))
 runtime=target/'root-mediatek'
 if not (runtime/'lib/ld-musl-aarch64.so.1').exists():raise ValueError('built filogic SDK runtime required')
 output.mkdir(parents=True);shutil.copy2(ROOT/'Makefile',output/'Makefile')
 for name in ('src','vendor','tests'):shutil.copytree(ROOT/name,output/name)
 names=['test-core','test-native','test-quic','test-udp','test-probe','test-path']
 command=['make','-j4',*[f'build/{n}' for n in names],f'CC={cc}',f'CPPFLAGS=-Isrc -I{target}/usr/include -DRECHECK_REQUIRE_QUIC_CLIENT=1',f'LDFLAGS=-L{target}/usr/lib','TLS_FLAGS=-lssl -lcrypto']
 with (output/'build.log').open('w') as log:subprocess.run(command,cwd=output,env={**os.environ,'STAGING_DIR':str(target)},stdout=log,stderr=subprocess.STDOUT,check=True)
 results={}
 for name in names:
  p=subprocess.run([str(qemu),'-L',str(runtime),str(output/'build'/name)],cwd=ROOT,capture_output=True,text=True,timeout=60)
  results[name]={'exit':p.returncode,'stdout':p.stdout,'stderr':p.stderr}
  if p.returncode:raise RuntimeError(json.dumps(results))
 print(json.dumps({'architecture':'aarch64','scope':'pure native checks; network interception not emulated','results':results},indent=2))
if __name__=='__main__':
 a=argparse.ArgumentParser();a.add_argument('--sdk',type=Path,required=True);a.add_argument('--qemu',type=Path,required=True);a.add_argument('--output',type=Path,required=True);v=a.parse_args();check(v.sdk.resolve(),v.qemu.resolve(),v.output.resolve())
