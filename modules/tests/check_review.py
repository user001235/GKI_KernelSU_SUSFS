"""Host tests for concurrency, script integration and reporting. No root required."""
import os, subprocess as sp, tempfile, shutil, time, fcntl
from pathlib import Path
root=Path(__file__).resolve().parents[1]
with tempfile.TemporaryDirectory() as tmp:
    bb=Path(tmp)/'bb'
    bb.write_text('''#!/bin/sh
case "$1" in
--list) [ "$NO_LIST" != 1 ] || exit 1; echo cat; [ "$LEGACY" = 1 ] || echo flock; exit 0 ;;
sleep) exec sleep .02 ;;
grep) if [ "$4" = /proc/modules ]; then exit 0; fi; [ "$FAIL_GREP" != 1 ] || exit 2 ;;
mv) [ "$FAIL_MV" != 1 ] || exit 1 ;;
awk) [ "$FAIL_AWK" != 1 ] || { echo broken; exit 1; } ;;
inotifyd) exit 1 ;;
esac
exec "$@"
''')
    bb.chmod(0o755)
    for name in ['kgsl-shadow-iso','cpuclock-shield']:
        d=Path(tmp)/name
        shutil.copytree(root/name/'ksu_module',d)
        logs=d/'logs'; logs.mkdir()
        env=dict(os.environ,BB=str(bb),PARAM_DIR=str(d),MODDIR=str(d),LOCKDIR=str(logs/'.tx.lock'))
        src=(d/'sync_exempt.sh').read_text()
        lock=src[src.index('acquire_tx_lock()'):].split('\n}',1)[0]+'\n}\n'
        snippet='cleanup_tx() { :; }\n'+lock+'acquire_tx_lock || exit 1; echo "held=$LOCK_HELD"'
        # Hold both the real lock and former probe file. No mkdir fallback may run.
        with (logs/'.tx-flock').open('w') as actual,(logs/'.tx-flock-probe').open('w') as probe:
            for fd in (actual,probe): fcntl.flock(fd,fcntl.LOCK_EX)
            workers=[sp.Popen(['sh','-c',snippet],env=env,stdout=sp.PIPE) for _ in range(5)]
            time.sleep(.25)
            assert all(p.poll() is None for p in workers) and not (logs/'.tx.lock').exists()
            fcntl.flock(actual,fcntl.LOCK_UN)
            for proc in workers:
                assert proc.communicate(timeout=5)[0]==b'held=\n' and proc.returncode==0
        assert sp.run(['sh','-c',snippet],env=dict(env,NO_LIST='1')).returncode!=0
        assert sp.run(['sh','-c',snippet],env=dict(env,FAIL_GREP='1')).returncode!=0
        assert sp.check_output(['sh','-c',snippet],env=dict(env,LEGACY='1'))==b'held=1\n'
        (logs/'.tx.lock/pid').unlink(); (logs/'.tx.lock').rmdir()
        print(name,'5 concurrent workers, contention, failed detection and legacy fallback PASS')
        if name.startswith('kgsl'):
            c=(root/name/'src/kgsl_shadow_iso.c').read_text()
            ctl=c.split('static ssize_t ctl_write',1)[1].split('static const struct proc_ops',1)[0]
            assert 'reset_memstore' not in c and 'release_orig_shadow_pages' not in ctl
            assert c.count('release_orig_shadow_pages();')==2
            assert 'fallback_untracked_events:' in c
            continue
        conf=d/'config.conf'
        conf.write_text('EXEMPT_SYSTEM_APPS=0\nENABLED=0\n')
        target=d/'exempt_uids'; target.write_text('old')
        sync=['sh',d/'sync_exempt.sh','live']
        assert sp.run(sync,env=env).returncode==2 and target.read_text()=='old'
        for f,v in [('policy_abi','2'),('exempt_count','0'),('uid_min','10000')]:
            (d/f).write_text(v)
        assert sp.run(sync,env=env).returncode==0 and target.read_text().strip()=='commit 0 10000'
        (d/'uid_min').write_text('9999')
        assert sp.run(sync,env=env).returncode!=0
        target.unlink();target.symlink_to('/dev/full')
        assert sp.run(sync,env=env).returncode!=0
        print('CPU old KO rejection, empty batch, readback mismatch and failed write PASS')
        (d/'sync_exempt.sh').write_text('echo call >> "$MODDIR/calls"\nexit 2\n')
        (d/'logs/.watcher-active').write_text('test-generation')
        assert sp.run(['sh','-c','. "$MODDIR/watcher_lib.sh"; retry_live_sync'],env=env).returncode==2
        assert (d/'calls').read_text().splitlines()==['call']
        (d/'calls').unlink()
        sp.run(['sh',d/'watcher_cb.sh','y','/data/system','packages.list'],env=env,check=True)
        time.sleep(.3)
        assert (d/'calls').read_text().splitlines()==['call']
        print('CPU permanent ABI error: no timed retry PASS')
        (d/'sync_exempt.sh').write_text('exit 0\n')
        for fail,expected in [('1','配置保存失败'),('0','监听启动失败')]:
            (d/'enabled').write_text('0')
            conf.write_text('EXEMPT_SYSTEM_APPS=1\nENABLED=0\n')
            r=sp.run(['sh',d/'action.sh'],env=dict(env,FAIL_MV=fail),capture_output=True,text=True)
            assert r.returncode and expected in r.stdout and '状态切换成功' not in r.stdout,r
        (d/'enabled').write_text('0')
        conf.write_text('EXEMPT_SYSTEM_APPS=1\nENABLED=0\n')
        old=conf.read_bytes()
        r=sp.run(['sh',d/'action.sh'],env=dict(env,FAIL_AWK='1'),capture_output=True,text=True)
        assert r.returncode and '配置保存失败' in r.stdout and conf.read_bytes()==old
        (d/'enabled').write_text('1')
        conf.unlink()
        r=sp.run(['sh',d/'action.sh'],env=env,capture_output=True,text=True)
        assert r.returncode==0 and conf.read_text()=='ENABLED=0\n',r
        (d/'watcher_lib.sh').unlink()
        r=sp.run(['sh',d/'action.sh'],env=env,capture_output=True,text=True)
        assert r.returncode and (d/'enabled').read_text().strip()=='0'
        print('CPU partial Action failures, missing config and missing watcher PASS')
