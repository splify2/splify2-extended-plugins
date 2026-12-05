#!/usr/bin/env python3
"""Build a private controller overlay without editing the steer checkout."""
import argparse,json,shutil,subprocess
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
def prepare(source,output):
 if output.exists():raise RuntimeError('output must not exist')
 files=subprocess.check_output(['git','-C',str(source),'ls-files','-z']).decode().split('\0')
 for name in files:
  if not name:continue
  src=source/name;dst=output/name
  if not src.is_file():continue
  dst.parent.mkdir(parents=True,exist_ok=True);shutil.copy2(src,dst)
 shutil.copy2(ROOT/'integration/steer/recheck.c',output/'src/kinds/recheck.c')
 registry=output/'src/kinds/kind.c';text=registry.read_text()
 anchor='extern const struct kind_ops kind_tgws __attribute__((weak));'
 if text.count(anchor)!=1:raise RuntimeError('unsupported steer kind registry')
 text=text.replace(anchor,anchor+'\nextern const struct kind_ops kind_recheck __attribute__((weak));')
 anchor='static const struct kind_ops no_tgws'
 at=text.index(anchor);text=text[:at]+'static const struct kind_ops no_recheck = { .name="recheck", .absent="recheck adapter not built" };\n'+text[at:]
 anchor='    { &kind_tgws,      &no_tgws,      NULL },'
 if text.count(anchor)!=1:raise RuntimeError('unsupported steer registry table')
 registry.write_text(text.replace(anchor,anchor+'\n    { &kind_recheck,   &no_recheck,   NULL },'))
 # Keep original source manifest intact; only this private build adds glue.
 make=output/'Makefile';make.write_text(make.read_text()+'\nCORE_SRC += src/kinds/recheck.c\n$(BUILD)/steerd: src/kinds/recheck.c\n')
 subprocess.run(['make','-C',str(output),'all'],check=True)
 revision=subprocess.check_output(['git','-C',str(source),'rev-parse','HEAD'],text=True).strip()
 print(json.dumps({'steer_revision':revision,'overlay':str(output),'controller':str(output/'build/steerd')}))
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--source',type=Path,required=True);p.add_argument('--output',type=Path,required=True);a=p.parse_args();prepare(a.source.resolve(),a.output.resolve())
