"""Host-only. Exercise the actual event loop and file locks with a fake kernel."""
import fcntl, os, struct, subprocess as sp, tempfile, time, zlib
from pathlib import Path

src = Path(__file__).resolve().parents[1]
fake = r'''
class GenlClient {
    bool live=false;
    KernelStatus status{};
    void trace(const char* event) {
        if (FILE* f=std::fopen("socket-events","a")) {
            std::fprintf(f,"%s\n",event);
            std::fclose(f);
        }
    }
public:
    bool connected() const { return live; }
    bool connect() { trace("connect"); return live=true; }
    void disconnect() { if (live) trace("disconnect"); live=false; }
    bool clearPolicy() {
        if (FILE* fp=std::fopen("clear-called","a")) std::fclose(fp);
        status={};
        return access("clear-fail",F_OK)!=0;
    }
    bool pushPolicy(const std::string& gen,const std::vector<CallerRow>& rows,uint8_t mode){
        if (rows.empty()) return clearPolicy();
        if (access("commit-fail",F_OK)==0) return false;
        status.enabled = true;
        status.isolatedMode = mode;
        status.callerCount = rows.size();
        status.generation = gen;
        if (access("slow",F_OK)==0) usleep(1300000);
        return true;
    }
    bool pushPolicyAndPackages(const std::string& gen,const std::vector<CallerRow>& rows,uint8_t mode,
                               const std::vector<std::pair<std::string, uint32_t>>& pkgs, uint32_t=0, const std::vector<std::vector<uint8_t>>* =nullptr){
        if (rows.empty()) return clearPolicy();
        if (access("commit-fail",F_OK)==0 || access("pkg-fail",F_OK)==0) return false;
        status.enabled = true;
        status.isolatedMode = mode;
        status.callerCount = rows.size();
        status.pkgCount = pkgs.size();
        status.generation = gen;
        if (FILE* f=std::fopen("aux-calls","a")) { std::fprintf(f,"joint-commit\n"); std::fclose(f); }
        if (access("slow",F_OK)==0) usleep(1300000);
        return true;
    }
    bool queryStatus(KernelStatus& st){
        st=status;
        st.complete=access("incomplete",F_OK)!=0;
        st.hooksMask=access("partial",F_OK)==0 ? 7 : 15;
        return true;
    }
    bool aux(const char* name) {
        if (!live) std::abort();
        if (FILE* f=std::fopen("aux-calls","a")) {
            std::fprintf(f,"%s\n",name);
            std::fclose(f);
        }
        return access(name,F_OK)!=0;
    }
    bool pushPackages(const std::vector<std::pair<std::string, uint32_t>>&, uint32_t=0, const std::vector<std::vector<uint8_t>>* =nullptr){return aux("pkg-fail");}
    bool pushApks(const std::vector<hma_apk_wire>&, uint32_t=0, const std::vector<uint8_t>* =nullptr){return aux("apk-fail");}
    bool patchApks(const std::vector<hma_apk_wire>&, const std::vector<hma_apk_del_wire>&, uint32_t=0, const std::vector<uint8_t>* =nullptr, bool=false){return aux("apk-fail");}
    bool refreshDirs(DirRefreshReport* rep=nullptr, const std::vector<uint32_t>* =nullptr) {
        if(rep) {
            *rep={};
            rep->ok=access("malformed-report",F_OK)!=0;
            rep->hasDetail=rep->ok;
            rep->errors=access("reported-error",F_OK)==0;
            rep->detail="synthetic";
        }
        return aux("dir-fail");
    }
    bool queryRule(uint32_t c, bool, uint32_t, const std::string&, QueryReply& out){out.resolvedUid=c;out.result=HMA_QUERY_VISIBLE;return true;}
    bool printStatus(){return true;}
};
'''

def wait(ok, timeout=5):
    end = time.monotonic()+timeout
    while time.monotonic() < end:
        if ok(): return
        time.sleep(.02)
    raise AssertionError("timeout")
def locked(file):
    if not file.exists(): return False
    with file.open('r') as f:
        try: fcntl.lockf(f, fcntl.LOCK_SH|fcntl.LOCK_NB)
        except BlockingIOError: return True
    return False

with tempfile.TemporaryDirectory() as tmp:
    d=Path(tmp)
    source=(src/'userspace/hma_prio_sync.cpp').read_text()
    source=source[:source.index('class GenlClient {')]+fake+source[source.index('struct SnapshotInfo {'):]
    source=source.replace('/data/misc',str(d/'misc')).replace('/dev/.hma',str(d/'.hma'))
    for name in ('/data/system','/data/app','/data/user_de','/data/user','/data/data'):
        source=source.replace(name,str(d/name[1:]))
    source=source.replace('"/data"','"'+str(d/'data')+'"')
    (d/'host.cpp').write_text(source)
    sp.run(['g++','-Isrc','-O2','-std=c++17','-fno-exceptions','-fno-rtti','-Wall','-Wextra','-Werror',
        d/'host.cpp','-o',d/'test'],check=True,cwd=src)
    os.chdir(d)
    system=d/'data/system'
    system.mkdir(parents=True)
    packages=system/'packages.list'
    packages.write_text('example.test 10000 0\n')
    app=d/'data/app'
    app.mkdir()
    (d/'data/user/0').mkdir(parents=True)
    calls=d/'aux-calls'
    hma=d/'misc/hide_my_applist'
    scope=hma/'uid_scope'
    scope.mkdir(parents=True)
    (hma/'config.json').write_text('{}')
    boot=Path('/proc/sys/kernel/random/boot_id').read_text().strip()
    ack=scope/'kernel_ack'
    flag=scope/'kernel_offload'
    active=scope/'active'
    lock=scope/'daemon.lock'
    conf=d/'config.conf'
    conf.write_text('# mode\nISOLATED_UNION=1\n')
    def write(path, text):
        p=path.with_suffix('.new')
        p.write_text(text)
        p.replace(path)
    def publish(num,ids,declared=None):
        generation='g50_'+str(num)
        sub=scope/generation
        sub.mkdir()
        for uid in ids:
            bits=bytearray(1250)
            bits[0]=2 if uid%100000==10000 else 1
            data=struct.pack('>4sII',b'HMU4',uid,1)+bits
            (sub/str(uid)).write_bytes(data+struct.pack('>I',zlib.crc32(data)))
        (sub/'summary').write_text('callers=%d\npackages=1\n'%(len(ids) if declared is None else declared))
        write(active,boot+' 1 '+generation+'\n')
    def command(cmd='refresh',code=0,part=''):
        r=sp.run(['./test',cmd],text=True,capture_output=True,timeout=7)
        assert r.returncode==code and part in r.stdout+r.stderr,(cmd,r.returncode,r.stdout,r.stderr,part)
    publish(1,[10000])
    flag.write_text('1\n')
    def normal():
        return ack.exists() and ack.read_text().endswith(' 1 0xf 1\n')
    cmd=['./test','--daemon','--config',str(conf)]
    if os.environ.get('HMA_TEST_LIMITS') == '1':
        # Private empty fixtures only. Observe the count in stderr, not device data.
        import shutil
        example=app/'example.test-sample'
        libs=example/'lib/arm64'
        libs.mkdir(parents=True)
        (example/'sample.apk').touch()
        for k in range(8201):
            (libs/(str(k)+'.so')).touch()
        report=sp.run(['./test','--once','--config',str(conf)],capture_output=True,text=True,timeout=15)
        assert report.returncode==0 and 'SO_seen=8201 SO_selected=8191 SO_omitted=10' in report.stderr,report
        print('PASS SO statistics',report.stderr.strip())
        (example/'sample.apk').unlink()
        report=sp.run(['./test','--once','--config',str(conf)],capture_output=True,text=True,timeout=15)
        assert report.returncode==0 and 'SO_seen=8201 SO_selected=8192 SO_omitted=9' in report.stderr,report
        print('PASS SO-only statistics',report.stderr.strip())
        shutil.rmtree(example)
    ctl=d/'.hma_prio_ctl'
    prop=d/'module.prop'
    original='id=hma_prio_shield\r\nversion=v1.0.19\r\ndescription=before\r\ncustom=unchanged'
    prop.write_bytes(original.encode())
    prop.chmod(0o644)
    def check_card(label):
        assert prop.read_bytes()==original.replace("before","最近同步 · "+label).encode(),prop.read_bytes()
    with open('log','w') as log:
        daemon=sp.Popen(cmd,stdout=log,stderr=log)
        try:
            wait(normal)
            calls.write_text('')
            command()
            assert 'joint-commit' in calls.read_text() and 'pkg-fail' not in calls.read_text(), calls.read_text()
            print('PASS normal refresh uses atomic joint policy+package transaction')
            check_card('主表及辅助请求完成')
            inode=prop.stat().st_ino
            command()
            assert prop.stat().st_ino==inode
            prop.write_bytes(original.encode())
            command()
            check_card('主表及辅助请求完成')
            for fault,reason in [('malformed-report','目录刷新回执不完整'),('reported-error','目录刷新有错误')]:
                marker=d/fault
                marker.touch()
                calls.write_text('')
                command(code=1,part=reason)
                assert normal()
                check_card(reason)
                # An unrelated active notification produces Cached and no new directory request.
                write(active,active.read_text())
                time.sleep(1.18)
                check_card(reason)
                assert calls.read_text().count('dir-fail')==1
                marker.unlink()
                command()
                check_card('主表及辅助请求完成')
            print('PASS directory warnings survive cached event, no extra requests, main ACK unchanged')
            print('PASS card preserves CRLF, unrelated keys, final line, external edits and no-op inode')
            events=Path('socket-events')
            def trace():
                return events.read_text().splitlines()
            recovery='本代未变化（辅助同步已恢复）'
            def recoveries():
                return Path('log').read_text().count(recovery)
            assert recoveries()==0
            # Fail the first attempt and the first retry. The next success sees
            # Cached twice in a row, so a change in main status cannot log it.
            events.write_text('')
            fault=Path('dir-fail')
            fault.touch()
            command(code=1,part='目录刷新失败')
            wait(lambda: trace().count('disconnect')==2)
            assert trace()==['disconnect','connect','disconnect'] and recoveries()==0
            fault.unlink()
            wait(lambda: recoveries()==1)
            assert trace()==['disconnect','connect']*2 and normal()
            # A further clean event in the same generation must stay quiet.
            calls.write_text('')
            write(packages,packages.read_text())
            wait(lambda: 'dir-fail' in calls.read_text())
            command()
            assert recoveries()==1 and trace()==['disconnect','connect']*2
            print('PASS cached retry reconnects and logs recovery exactly once on attempt 3')
            if os.environ.get('HMA_TEST_LIMITS') == '1':
                # Keep a single failure present through one additional idle interval.
                fault=Path('dir-fail')
                fault.touch()
                calls.write_text('')
                command(code=1,part='仅主表')
                last=time.monotonic()
                elapsed=[]
                for limit in (2,3,4,5):
                    wait(lambda: calls.read_text().count('dir-fail')>=limit,timeout=15)
                    now=time.monotonic()
                    elapsed.append(round(now-last,2))
                    last=now
                wait(lambda: '已停止本轮定时重试' in Path('log').read_text())
                time.sleep(11.5)
                assert daemon.poll() is None and calls.read_text().count('dir-fail')==5
                assert Path('log').read_text().count('已停止本轮定时重试')==1
                print('PASS retry budget, seconds',elapsed,'then 11.5s idle without a sixth attempt')
                fault.unlink()
                command()
                assert normal()
                print('PASS manual request after budget exhaustion')
            for fault,reason in [('pkg-fail','包表提交失败'),('apk-fail','APK 表提交失败'),('dir-fail','目录刷新失败')]:
                events.write_text('')
                Path(fault).touch()
                command(code=1,part=reason)
                assert normal() and trace()==['disconnect']
                Path(fault).unlink()
                command()
                assert trace()==['disconnect','connect']
            assert recoveries()==1
            print('PASS package, APK and directory failure reset the socket, manual refresh reconnects')
            events.write_text('')
            saved_packages=packages.read_text()
            for corrupt in ['bad-record\n','test wrong 0\n']:
                packages.write_text(corrupt)
                calls.write_text('')
                command(code=1,part='辅助数据读取失败')
                assert 'pkg-fail' not in calls.read_text()
                assert not trace()
            Path('dir-fail').touch()
            command(code=1,part='辅助数据读取失败')
            assert trace()==['disconnect']
            Path('dir-fail').unlink()
            command(code=1,part='辅助数据读取失败')
            assert trace()==['disconnect','connect']
            print('PASS local errors preserve socket unless the independent directory request also fails')
            packages.write_text(saved_packages)
            app.rename(d/'removed')
            calls.write_text('')
            command(code=1,part='辅助数据读取失败')
            assert 'apk-fail' not in calls.read_text()
            (d/'removed').rename(app)
            packages.write_text('')
            calls.write_text('')
            command()
            assert 'apk-fail' in calls.read_text()
            packages.write_text(saved_packages)
            command()
            print('PASS auxiliary failure reporting, missing directory, invalid input, valid empty list and recovery')
            assert locked(lock)
            old=lock.with_name('old')
            lock.rename(old)
            wait(lambda: locked(lock) and not locked(old) and normal())
            command('clear',3)
            command('--once',3)
            assert sp.run(cmd,timeout=3).returncode==3
            assert int((d/'.hma_prio_sync.pid').read_text())==daemon.pid
            print("PASS lock replacement, exclusive writer, clear rejection, PID")
            write(conf,'ISOLATED_UNION=0\n')
            command(part='configured=0')
            assert ack.read_text().endswith(' 1 0xf 0\n')
            write(conf,'ISOLATED_UNION=2\n')
            command(code=1,part='config.conf')
            write(flag,'0\n')
            command(part='已关闭')
            assert ack.read_text()=='OFF\n'
            conf.unlink()
            write(flag,'1')
            command(part='configured=1')
            assert normal()
            for v in ['10\n','1 \n','1\n0','1\0','']:
                write(flag,v)
                command(code=1,part='格式错误')
            flag.unlink()
            command(code=1,part='等待')
            write(flag,'1\n')
            command()
            # Changing a config to invalid must not leave an apparent success.
            write(conf,'ISOLATED_UNION=9\n')
            command(code=1,part='config.conf')
            assert ack.read_text()=='ERROR\n'
            write(conf,'ISOLATED_UNION=1\n')
            command()
            assert normal()
            # An unrelated file using the older fixed temporary name is never touched.
            sentinel=scope/'kernel_ack.next'
            sentinel.write_text('keep')
            command()
            assert sentinel.read_text()=='keep'
            assert (ack.stat().st_mode & 0o777)==0o644
            assert not list(scope.glob('kernel_ack.tmp.*'))
            print("PASS invalid config revokes ACK, independent temporary file")
            print("PASS live mode, malformed input, missing switch, explicit off, recovery")
            summary=scope/'g50_1'/'summary'
            saved=summary.read_text()
            for value in ('','callers=1\ncallers=1\n','callers=-1\n','callers=0\n'):
                write(summary,value)
                command(code=1,part='格式错误')
            write(summary,saved)
            row=summary.parent/'10000'
            row.rename(row.with_name('010000'))
            command(code=1,part='格式错误')
            row.with_name('010000').rename(row)
            data=row.read_bytes()
            bad=data[:12]+bytes([1])+data[13:-4]
            row.write_bytes(bad+struct.pack('>I',zlib.crc32(bad)))
            command(code=1,part='格式错误')
            row.write_bytes(data)
            command()
            print('PASS empty/duplicate/invalid counts, leading zero and self bit')
            publish(2,[])
            command(part='无有效规则')
            assert ack.read_text().endswith('g50_2 0 0xf 0\n')
            write(active,boot+' 1 gINVALID\n')
            command(code=1,part='格式错误')
            publish(3,[],2049)
            command(code=1,part='超出容量')
            time.sleep(.15)
            before=Path('log').stat().st_size
            time.sleep(1.2)
            assert Path('log').stat().st_size==before
            publish(4,[u*100000+10000 for u in range(16)])
            command()
            publish(5,[u*100000+10000 for u in range(17)])
            command(code=1,part='超出容量')
            publish(6,range(10000,12048))
            command()
            assert ' 2048 0xf ' in ack.read_text()
            print("PASS empty ACK, invalid generation, capacity 2048/2049, extra users 15/16")
            publish(7,[10000])
            command()
            Path('clear-called').unlink(missing_ok=True)
            for fault in ('incomplete','partial','commit-fail'):
                Path(fault).touch()
                command(code=1,part='ERROR')
                assert ack.read_text()=='ERROR\n'
                if fault=='incomplete':
                    assert not Path('clear-called').exists()
                Path(fault).unlink()
                command()
                assert normal()
            Path('clear-fail').touch()
            write(flag,'0')
            command(code=1,part='未确认')
            assert ack.read_text()!='OFF\n'
            Path('clear-fail').unlink()
            write(flag,'1')
            command()
            print("PASS failed commits, incomplete/partial STATUS, failed clear and retry")
            Path('slow').touch()
            then=time.monotonic()
            first=sp.Popen(['./test','refresh'],stdout=sp.PIPE)
            wait(lambda:(ctl/'request').exists())
            command(code=3)
            assert first.wait(timeout=5)==0 and time.monotonic()-then>1.2
            Path('slow').unlink()
            command()
            print("PASS delayed refresh and concurrent request isolation")
            scope.rename(hma/'oldscope')
            scope.mkdir()
            publish(8,[10000])
            write(flag,'1\n')
            wait(lambda: normal() and locked(lock))
            assert 'g50_8' in ack.read_text()
            assert not locked(hma/'oldscope/daemon.lock')
            print("PASS whole scope replacement and automatic resubscription")
            # Same generation, different session: no unchanged-cache shortcut, and stdout flushes immediately.
            wait(lambda: 'generation=g50_8 ' in Path('log').read_text())
            before_count=Path('log').read_text().count('generation=g50_8 ')
            write(active,boot+' 2 g50_8\n')
            wait(lambda: ack.read_text().startswith(boot+' 2 g50_8 '))
            wait(lambda: Path('log').read_text().count('generation=g50_8 ') > before_count)
            # Oversized or NUL-containing active file is Malformed (no retry spin).
            write(active,'x'*200)
            command(code=1,part='格式错误')
            write(active,boot+' 2 g50_8\x00\n')
            command(code=1,part='格式错误')
            write(active,boot+' 2 g50_8\n')
            command()
            # Replacing the file with one already locked must not start a second writer.
            incoming=scope/'incoming'
            with incoming.open('w') as f:
                fcntl.lockf(f,fcntl.LOCK_EX|fcntl.LOCK_NB)
                incoming.replace(lock)
                command(code=1,part='独占锁')
            command()
            assert locked(lock)
            write(flag,'10')
            write(active,'OFF\n')
            command(part='已关闭')
            assert ack.read_text()=='OFF\n'
            print("PASS session change, contended lease, explicit active OFF")
        finally:
            daemon.terminate()
            daemon.wait(timeout=6)
        assert daemon.returncode==0
        assert '同步器已停止' in prop.read_text()
        assert ack.read_text()=='OFF\n' and not locked(lock)
        command('clear')
        print('PASS stop and offline clear')
        calls.write_text('')
        conf.write_text('ISOLATED_UNION=9\n')
        def once(code):
            out=sp.run(['./test','--once','--config',str(conf)],capture_output=True,text=True,timeout=5)
            assert out.returncode==code,(out.stdout,out.stderr)
        once(0)
        assert ack.read_text()=='OFF\n' and not calls.read_text()
        publish(10,[10000])
        write(flag,'1')
        once(1)
        assert not calls.read_text()
        conf.write_text('ISOLATED_UNION=1\n')
        Path('dir-fail').touch()
        once(1)
        Path('dir-fail').unlink()
        for name in ('reported-error','malformed-report'):
            (d/name).touch()
            once(1)
            (d/name).unlink()
        print('PASS one-shot refresh returns nonzero for reported and incomplete results')
        once(0)
        assert calls.read_text()
        print('PASS one-shot OFF over invalid config, invalid config skips work, partial failure and recovery')

    if os.environ.get('HMA_TEST_TIMEOUT') == '1':
        # The cached success for a different token must not complete this request.
        (ctl/'reply').write_text('old-token OK stale-reply')
        start=time.monotonic()
        reply=sp.run(['./test','refresh'],capture_output=True,text=True,timeout=26)
        elapsed=time.monotonic()-start
        assert reply.returncode==4 and '超时' in reply.stderr and 19.8<=elapsed<26
        assert not (ctl/'request').exists()
        print('PASS stale reply and no-daemon timeout (%.2f s)'%elapsed)
