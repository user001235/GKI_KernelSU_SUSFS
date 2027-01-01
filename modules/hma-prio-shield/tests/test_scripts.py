"""Exercise KSU shell scripts in a temporary module directory."""
import os, subprocess, tempfile
from pathlib import Path

ksu=Path(__file__).resolve().parents[1]/'ksu_module'
with tempfile.TemporaryDirectory() as temp:
    d=Path(temp)
    (d/'bin').mkdir()
    (d/'hma_prio_shield.ko').write_bytes(b'test')
    (d/'module.prop').write_text('version=v1.0.19\n')
    (d/'config.conf').write_text('ISOLATED_UNION=1\n')
    (d/'prior').write_text('ISOLATED_UNION=0\n')
    for file,body in [('bb','case "$1" in setsid) exit 0;; *) exec "$@";; esac'),
        ('bin/hma_prio_sync','case "$1" in refresh) exit "$REFRESH";; status) exit "$STATUS";; *) exit 99;; esac')]:
        (d/file).write_text('#!/bin/sh\n'+body+'\n')
        (d/file).chmod(0o755)
    setup=(ksu/'customize.sh').read_text().replace('/data/adb/modules/hma_prio_shield/config.conf',str(d/'prior'))
    subprocess.run(['sh','-ec','set_perm(){ :; }\nabort(){ exit 9; }\n'+setup],
                   env=dict(os.environ,MODPATH=temp),check=True)
    assert (d/'config.conf').read_bytes()==(d/'prior').read_bytes()
    print('PASS staged update preserves previous config')
    action=(ksu/'action.sh').read_text().replace('/data/adb/ksu/bin/busybox',str(d/'bb')).replace('/dev/.hma_prio_sync.pid',str(d/'pid')).replace('/sys/module/hma_prio_shield/version',str(d/'version'))
    (d/'version').write_text('1.0.16\n')
    (d/'action.sh').write_text(action)
    for refresh,status,expected in [(0,0,0),(1,0,1),(3,0,3),(4,0,4),(0,1,1),(3,1,1),(4,1,1)]:
        p=subprocess.run(['sh',d/'action.sh'],capture_output=True,text=True,timeout=3,
          env=dict(os.environ,REFRESH=str(refresh),STATUS=str(status)))
        assert p.returncode==expected and '版本不同' in p.stdout,(p.stdout,p.stderr,p.returncode)
        assert ('刷新命令返回码' in p.stdout)==bool(refresh),p.stdout
        if refresh: assert f'刷新命令返回码 {refresh}' in p.stdout,p.stdout
        assert ('状态查询失败或回执不完整' in p.stdout)==bool(status),p.stdout
    print('PASS 7 Action combinations including simultaneous refresh and status errors')
    print('PASS version mismatch and Action success/error/busy/timeout/unreadable status')

# The fake module tools below can only write to the test directory.
with tempfile.TemporaryDirectory() as temp:
    d=Path(temp)
    (d/'bin').mkdir()
    script=(ksu/'uninstall.sh').read_text().replace('/data/adb/ksu/bin/busybox',str(d/'bb')).replace('/dev/.hma_prio_sync.pid',str(d/'pid'))
    (d/'uninstall.sh').write_text(script)
    (d/'bb').write_text('''#!/bin/sh
case "$1" in
cat|grep) exec "$@" ;;
lsmod) [ "$LIST" = 0 ] || exit 7; echo "hma_prio_shield 123 1";;
rmmod) echo unload >>calls; exit "$REMOVE";;
*) exit 93 ;;
esac
''')
    (d/'bin/hma_prio_sync').write_text('#!/bin/sh\necho "$1" >>calls\nexit "$CLEAR"\n')
    for f in [d/'bb',d/'bin/hma_prio_sync']: f.chmod(0o755)
    for ls,clear,remove,code,calls in [(1,0,0,1,[]),(0,1,0,1,['clear']),(0,0,1,1,['clear','unload']),(0,0,0,0,['clear','unload'])]:
        (d/'calls').write_text('')
        p=subprocess.run(['sh',d/'uninstall.sh'],capture_output=True,text=True,cwd=d,timeout=3,
            env=dict(os.environ,LIST=str(ls),CLEAR=str(clear),REMOVE=str(remove)))
        assert p.returncode==code and (d/'calls').read_text().splitlines()==calls
        if remove:
            assert '卸载失败' in p.stdout and '仍可能驻留' in p.stdout and '已卸载' not in p.stdout
        if clear: assert '清空未确认' in p.stderr
        if code==0: assert '内核模块已卸载' in p.stdout
    print('PASS mocked list, clear, unload failures and success')
