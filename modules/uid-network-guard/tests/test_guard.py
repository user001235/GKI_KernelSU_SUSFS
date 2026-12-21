"""Run the real KSU controller, using isolated mock PMS/Settings/sysfs endpoints."""
from pathlib import Path
import os,shutil,subprocess,tempfile
source=Path(__file__).resolve().parents[1]/'ksu_module'
with tempfile.TemporaryDirectory() as tmp:
    d=Path(tmp)
    def put(name,data,executable=False):
        f=d/name
        f.write_text(data)
        if executable: f.chmod(0o755)
    def get(name): return (d/name).read_text().strip()
    def run(mode,data='',ok=True):
        shell=[busy,'sh'] if busy else ['sh']
        r=subprocess.run(shell+[str(d/'guard.sh'),'query-v3',mode],text=True,capture_output=True,
                         input=data,env=env,cwd=d,timeout=8)
        assert (r.returncode==0)==ok,(mode,r.returncode,r.stderr,r.stdout[:100])
        return r.stdout
    def mask(*uids):
        v=[0]*2500
        for u in uids: v[(u-10000)//4]|=1<<(u%4)
        return ''.join(format(x,'x') for x in v)
    env=dict(os.environ,PATH=str(d)+':'+os.environ['PATH'])
    busy=shutil.which('busybox')
    put('bb','#!/bin/sh\nexec "$@"\n',True)
    put('guard.sh',(source/'guard.sh').read_text().replace('/data/adb/uid_network_query_v3',str(d/'state')).replace('/sys/module/uid_network_guard/parameters',tmp).replace('/data/adb/ksu/bin/busybox',busy or str(d/'bb')).replace('/proc/sys/kernel/random/boot_id',str(d/'bootid')))
    shutil.copy(source/'policy.awk',d)
    put('cmd','''#!/bin/sh
case "$*" in
 "package list packages -s -U --user 0") cat system ;;
 "package list packages -3 -U --user 0") cat third ;;
 "package query-services --components --user 0 -a android.net.VpnService") cat vpn ;;
 *) exit 80 ;;
esac
''',True)
    put('settings','''#!/bin/sh
case "$1:$3" in
 get:boot_count) cat boot_count ;;
 get:uid_network_query_v3) cat setting ;;
 put:uid_network_query_v3) [ ! -e fail_write ] || exit 4; echo "$4" > setting
   if [ -e fail ]; then rm fail; exit 3; fi ;;
 delete:uid_network_query_v3) [ ! -e fail_delete ] || exit 4; echo null > setting ;;
 *) exit 81 ;;
esac
''',True)
    put('boot_count','12'); put('bootid','boot1\n'); put('query_mask',mask()+'\n'); put('denied_queries','8\n');put('setting','null\n')
    system='package:android uid:1000\npackage:mi.ext uid:10001\npackage:updated.sys uid:10002\n'
    manager='package:dev.local.uidnetworkguard uid:10003\n'
    third=manager+'''package:sys.shared uid:10001
package:vpn.client uid:10004
package:vpn.shared uid:10004
package:chosen.app uid:10005
package:chosen.shared uid:10005
package:denied.app uid:10006
package:flag.updated uid:10007
package:last.app uid:19999
package:first.app uid:10000
'''
    put('system',system);put('third',third);put('vpn','vpn.client/.Tunnel\n')
    legacy=subprocess.run(['sh',str(d/'guard.sh'),'on'],input=mask()+'\n',text=True,capture_output=True,env=env,cwd=d)
    assert legacy.returncode==15 and get('query_mask')==mask()
    rows=run('list')
    assert 'STATE off 8 ' in rows and 'chosen.app' in rows and 'sys.shared' not in rows and 'vpn.shared' not in rows and 'uidnetworkguard' not in rows
    payload=mask(10000,10006,19999)+'\nA chosen.app\nP flag.updated\n'
    run('on',payload)
    assert get('query_mask')==mask(10000,10006,19999) and get('setting')=='12:'+get('query_mask')
    assert 'ROW 10005 chosen.shared 1' in run('list')
    before=get('state/config')
    run('on',mask()+'\n',False)
    put('system','');run('sync',ok=False);put('system',system)
    put('third',third+'bad line\n');run('sync',ok=False);put('third',third)
    put('fail','1');run('on',mask(10000,10005,10006,10007,19999)+'\n',False)
    assert get('state/config')==before and get('query_mask')==mask(10000,10006,19999)
    assert get('setting')=='12:'+get('query_mask')
    put('third',third.replace('chosen.app','other.app').replace('chosen.shared','other.shared')+'package:new.app uid:10100\n')
    run('sync')
    assert get('query_mask')==mask(10000,10005,10006,10100,19999)
    put('third',third);put('system',system+'package:sys.new uid:10006\n')
    run('sync');assert get('query_mask')==mask(10000,19999)
    put('system','');run('off');assert get('query_mask')==mask() and get('setting')=='null'
    assert 'A chosen.app' in get('state/config')
    put('system',system);run('on',payload);put('bootid','boot2\n');put('query_mask',mask()+'\n')
    run('sync');assert get('query_mask')==mask() and 'STATE drift' in run('list')
    put('boot_count','13');assert 'STATE off' in run('list')
    run('on',payload)
    original=get('setting')
    put('setting','null');assert 'STATE drift' in run('list')
    put('setting',original);assert 'STATE on' in run('list')
    put('fail_delete','1');run('off')
    assert get('setting')=='off' and get('query_mask')==mask()
    run('on',payload);put('fail_write','1');run('off',ok=False)
    assert get('query_mask')==mask() and get('state/config').splitlines()[0]=='off'
    assert (d/'state/off.pending').exists() and 'STATE drift' in run('list')
    run('on',payload,ok=False)
    (d/'fail_write').unlink();(d/'fail_delete').unlink()
    run('retry');assert get('setting')=='null' and not (d/'state/off.pending').exists()
    assert 'A chosen.app' in get('state/config')
    run('on',payload);run('retry');assert get('setting')=='13:'+get('query_mask')
    (d/'query_mask').unlink()
    assert run('off').strip()=='OK_NO_KO' and get('setting')=='null'
    put('query_mask',mask()+'\n')
    run('on',payload);(d/'query_mask').unlink();(d/'query_mask').mkdir()
    run('off',ok=False)
    assert get('setting')=='null' and (d/'state/off.pending').exists()
    (d/'query_mask').rmdir();put('query_mask',mask(10000)+'\n');run('retry')
    assert get('query_mask')==mask() and not (d/'state/off.pending').exists()
    print('PASS: mismatch, interrupted cleanup, failed delete, retry, missing KO, failed KO write, stale retry')
    put('vpn','No services found\n');run('on',mask(10000,10004,10005,10006,10007,19999)+'\n')
    put('third',third.replace(manager,''));run('sync');assert get('query_mask')==mask()
    print('PASS: system/shared UID, VPN, whitelist, invalid scans, rollback, UID reuse, package changes, off, reboot, manager removal',busy or 'host utilities')
