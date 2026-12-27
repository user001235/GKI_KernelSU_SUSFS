"""Exercise the actual sync script with an isolated BusyBox/proc fixture."""
import os,subprocess as sp,tempfile,shutil
from pathlib import Path
root=Path(__file__).resolve().parents[1]/'path-shield/ksu_module'
with tempfile.TemporaryDirectory() as t:
    d=Path(t)/'mod';shutil.copytree(root,d)
    bb=d/'bb'
    bb.write_text(r'''#!/bin/sh
case "$1" in
--list) echo cat; echo flock; exit 0;;
grep) if [ "$3" = flock ] && [ "$BROKEN" = 1 ]; then exit 2; fi;;
dd)
    line=$(cat "${2#if=}")
    echo "$line" >> "$TRACE"
    case "$line" in
      exempt_commit*) [ "$MOCK_FAIL" != 1 ] || exit 1
        [ "$MISSING" != 1 ] || exit 0
        echo "[exempt_appids (${ACTUAL:-${line#* }})]";;
    esac
    exit 0;;
esac
exec "$@"
''')
    bb.chmod(0o755)
    proc=d/'status';proc.touch()
    trace=d/'trace'
    def run(**kw):
        trace.write_text('')
        return sp.run(['sh',d/'sync_exempt.sh'],env=dict(os.environ,BB=str(bb),PROC=str(proc),TRACE=str(trace),**kw),timeout=15).returncode
    for n in (0,1,200,201):
        (d/'rules.conf').write_text('exempt_system_apps 0\n'+''.join(f'exempt {10000+i}\n' for i in range(n)))
        assert run()==0
        lines=trace.read_text().splitlines()
        assert lines[0]=='exempt_begin' and lines[-1]==f'exempt_commit {n}' and len(lines)==2+(n+199)//200
    (d/'rules.conf').write_text('exempt_system_apps 0\nexempt 10001\n')
    assert run(MOCK_FAIL='1') and run(MISSING='1') and run(ACTUAL='2')
    assert run(BROKEN='1') and not trace.read_text()
    print('Sync 0/1/200/201 AppIDs, failed commit, missing/wrong count and failed lock detection PASS')
