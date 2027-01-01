"""Exercise the actual reply decoders with synthetic data; no kernel or Android services."""
from pathlib import Path
import os, tempfile, subprocess as sp
src=Path(__file__).resolve().parents[1]
s=(src/'userspace/hma_prio_sync.cpp').read_text()
begin=s.index('        MsgBuf req{};')
end=s.index('    template <typename T>',begin)
transport=r"""
        if(!replyOut) abort();
        const int which=atoi(getenv("CASE"));
        auto& b=*replyOut;
        b.len=NLMSG_HDRLEN+GENL_HDRLEN;
        auto word=[&](int key,uint32_t v,size_t size=4){appendAttr(b,key,&v,size);};
        auto byte=[&](int key,uint8_t v){appendAttr(b,key,&v,1);};
        if(cmd==HMA_PRIO_CMD_QUERY) {
            byte(HMA_PRIO_ATTR_QUERY_RESULT,which==1?255:HMA_QUERY_VISIBLE);
            word(HMA_PRIO_ATTR_QUERY_RESOLVED,10000,which==2?2:4);
            if(which!=3) word(HMA_PRIO_ATTR_QUERY_HIDDEN_COUNT,1);
            word(HMA_PRIO_ATTR_QUERY_APP_ID,which==4?10001:0xffff);
            return true;
        }
        if (cmd==HMA_PRIO_CMD_STATUS) {
            uint64_t zero=0;
            if(which!=14) byte(HMA_PRIO_ATTR_ENABLED,which==15?2:(which>=17?1:0));
            byte(HMA_PRIO_ATTR_ISOLATED_MODE,which==15?2:0);
            word(HMA_PRIO_ATTR_CALLER_COUNT,0,which==14?2:4);
            if(which!=14) word(HMA_PRIO_ATTR_HOOKS_MASK,15);
            if(which!=14) appendAttr(b,HMA_PRIO_ATTR_HIDDEN_PAIRS,&zero,8);
            if(which==16) appendAttr(b,HMA_PRIO_ATTR_GEN_STR,"a\nb",4);
            else if(which!=14) appendAttr(b,HMA_PRIO_ATTR_GEN_STR,"",1);
            if(which==12 || which==13) {
                word(HMA_PRIO_ATTR_MAX_CALLERS,2048);
                word(HMA_PRIO_ATTR_PKG_COUNT,0,which==13?2:4);
                if(which==13) appendAttr(b,HMA_PRIO_ATTR_APK_COUNT,&zero,8);
                else word(HMA_PRIO_ATTR_APK_COUNT,5);
                uint64_t big=UINT64_MAX;
                appendAttr(b,HMA_PRIO_ATTR_TAG_NAMED,&big,which==13?4:8);
                appendAttr(b,HMA_PRIO_ATTR_HIT_GETPRIO,&big,8);
                appendAttr(b,HMA_PRIO_ATTR_HIT_DIR,&zero,8);
            }
            if (which==17 || which==18 || which==19 || which==21)
                word(HMA_PRIO_ATTR_APK_DIR_COUNT,which==18?0:6,which==21?2:4);
            if (which==17 || which==18 || which==20 || which==21)
                word(HMA_PRIO_ATTR_DATA_DIR_COUNT,which==18?0:42);
            if (which==22) appendAttr(b,HMA_PRIO_ATTR_DATA_DIR_COUNT,&zero,8);
            if (which==10) return true;
            word(HMA_PRIO_ATTR_DEGRADE_MASK,which==11?1:0);
            appendAttr(b,HMA_PRIO_ATTR_DEGRADE_REASON,"none",5);
        } else if (cmd!=HMA_PRIO_CMD_DIR_REFRESH) abort();
        word(HMA_PRIO_ATTR_DIR_COUNT,10);
        word(HMA_PRIO_ATTR_DIR_ADDED,2);
        word(HMA_PRIO_ATTR_DIR_PRUNED,1);
        if(which!=1) word(HMA_PRIO_ATTR_DIR_ERRORS,which==8?1:0,which==2?2:4);
        uint32_t cats[]={1,2,3,4};
        if(which==3) cats[0]=2;
        if(which==4) {cats[0]=UINT32_MAX;cats[1]=4;}
        appendAttr(b,HMA_PRIO_ATTR_DIR_CATS,cats,which==5?4:sizeof(cats));
        if(which==6) appendAttr(b,HMA_PRIO_ATTR_DIR_DETAIL,"bad",3);
        else if(which==7) appendAttr(b,HMA_PRIO_ATTR_DIR_DETAIL,"x\ny",4);
        else appendAttr(b,HMA_PRIO_ATTR_DIR_DETAIL,"summary",8);
        if(which==9) word(HMA_PRIO_ATTR_DIR_ERRORS,0);
        return true;
    }
"""
s=s[:begin]+transport+s[end:]
a=s.index('    bool connect() {')
b=s.index('    bool pushPolicy(',a)
s=s[:a]+'''    bool connect(){ return true; }
'''+s[b:]
# Synthetic directory fixtures only. No device paths, sockets or module loading.
s=s.replace('"/dev/.hma_prio_ctl"', '"./runtime"').replace('"/data/', '"./data/')
s=s.replace("DataDirReport countAppDataDirs(", r"""
static DIR* testOpen(const char* name) {
    const int n = atoi(getenv("CASE"));
    if ((n==31 && !strcmp(name,"./data/user/10")) || n==32) { errno=EACCES; return nullptr; }
    return opendir(name);
}
static dirent* testRead(DIR* d) {
    if (atoi(getenv("CASE"))==33) { errno=EIO; return nullptr; }
    return readdir(d);
}
static int testStat(int d, const char* name, struct stat* st, int flags) {
    if (atoi(getenv("CASE"))==34) { errno=EACCES; return -1; }
    return fstatat(d,name,st,flags);
}
#define opendir testOpen
#define readdir testRead
#define fstatat testStat
DataDirReport countAppDataDirs(""").replace("bool collectPackagesAndApks(", """
#undef opendir
#undef readdir
#undef fstatat
bool collectPackagesAndApks(""")
s=s.replace('int main(int argc, char** argv) {','''int main(int argc, char** argv) {
    if (argc==2 && !strcmp(argv[1],"measure")) {
        std::vector<std::pair<std::string, uint32_t>> packages;
        std::vector<hma_apk_wire> files;
        for (int pass=0; pass<2; ++pass) {
            uint32_t apk=0;
            DataDirReport data{};
            if (!collectPackagesAndApks(packages, files, &apk, &data)) return 1;
            saveAppDirs(std::to_string(apk), data.label());
            printf("%u %s;", apk, data.label().c_str());
        }
        return 0;
    }
    if (argc==2 && !strcmp(argv[1],"fixture")) {
        GenlClient c;
        DirRefreshReport r{};
        if(!c.refreshDirs(&r)) return 1;
        printf("complete=%d errors=%u",int(r.ok),r.errors);
        return 0;
    }
    if(argc==2 && !strcmp(argv[1],"card")) {
        updateModulePropDescription("config.conf","change");
        return 0;
    }''')
with tempfile.TemporaryDirectory() as name:
    d=Path(name)
    (d/'reader.cpp').write_text(s)
    sp.run(['g++','-std=c++17','-O1','-fsanitize=address,undefined','-no-pie','-I'+str(src/'src'),
            d/'reader.cpp','-o',d/'reader'],check=True)
    def run(n,*args,rc=0):
        p=sp.run([d/'reader',*args],cwd=d,capture_output=True,text=True,timeout=4,
                 env=dict(os.environ,CASE=str(n),ASAN_OPTIONS='detect_leaks=0',UBSAN_OPTIONS='halt_on_error=1'))
        assert p.returncode==rc and 'Sanitizer' not in p.stderr and 'runtime error' not in p.stderr,p
        return p.stdout
    for n in range(10):
        assert run(n,'fixture')=='complete=%d errors=%d'%(n in (0,8),n==8),n
    print('PASS 10 directory replies: normal, missing, short, inconsistent, overflow, text, error and duplicate')
    for n,expected in [(0,'added=2 pruned=1 errors=0'),(1,'dir_refresh  : unavailable'),
            (2,'dir_refresh  : unavailable'),(3,'dir_cats     : unavailable'),
            (8,'dir_error    : summary'),(10,'degraded     : unavailable'),(11,'0x1 (unknown)')]:
        assert expected in run(n,'status'),n
    print('PASS 7 STATUS cases including legacy and inconsistent optional fields')
    legacy=run(10,'status')
    assert 'pkgs=unavailable apks=unavailable dir_guards=unavailable tag_named=unavailable' in legacy,legacy
    assert 'callers      : 0 / unavailable' in legacy
    assert 'hits         : getprio=unavailable setprio=unavailable ioprio=unavailable dir=unavailable stat=unavailable' in legacy
    valid=run(12,'status')
    assert 'pkgs=0 apks=5 dir_guards=10 tag_named=18446744073709551615' in valid
    assert 'getprio=18446744073709551615 setprio=unavailable ioprio=unavailable dir=0 stat=unavailable' in valid
    assert 'callers      : 0 / 2048' in valid and 'generation   : (none)' in valid
    malformed=run(13,'status')
    assert 'pkgs=unavailable apks=unavailable dir_guards=10 tag_named=unavailable' in malformed
    partial=run(14,'status',rc=1)
    for field in ['enabled      ', 'hooks        ', 'generation   ', 'callers      ', 'hidden_pairs ']:
        assert field+': unavailable' in partial,partial
    bad_modes=run(15,'status',rc=1)
    assert 'enabled      : unavailable' in bad_modes and 'isolated_mode: unavailable' in bad_modes
    bad_label=run(16,'status')
    assert 'generation   : unavailable' in bad_label and 'a\nb' not in bad_label
    print('PASS 6 STATUS display cases: absent, zero/uint64, wrong widths, partial, bad modes and multiline label')
    assert 'scope=scoped' in run(0,'query','10000')
    for n in [1,2,3,4]:run(n,'query','10000',rc=1)
    for argv in [['query',''],['query',' +5'],['query','01'],['query','2147483648'],
                 ['query','10000','2147483648'],['query','10000','-1'],['query','10000',''],
                 ['query','10000','abc','x'],['status','query','10000'],['status','clear']]:
        run(0,*argv,rc=2)
    print('PASS query summary, 4 invalid replies, 10 invalid CLI forms')
    file=d/'module.prop'
    for data in ('id=other\ndescription=old','id=hma_prio_shield\ndescription=a\ndescription=b',
                 'id=hma_prio_shield\nid=hma_prio_shield\ndescription=a','id=hma_prio_shield\nname=x'):
        file.write_text(data)
        file.chmod(0o644)
        run(0,'card')
        assert file.read_text()==data
    real=d/'real'
    file.unlink()
    real.write_text('id=hma_prio_shield\ndescription=x')
    file.symlink_to(real)
    run(0,'card')
    assert file.is_symlink() and real.read_text().endswith('=x')
    print('PASS card rejects unrelated, duplicated or missing fields and symlinks')

    for n,apk,data in [(10,'unavailable','unavailable'),(17,6,42),(18,0,0),(19,6,'unavailable'),
                       (20,'unavailable',42),(21,'unavailable',42),(22,'unavailable','unavailable')]:
        out=run(n,'status')
        assert 'apk_dirs=unavailable data_dirs=unavailable' in out,out
        assert f'no_sample (raw_apk={apk} raw_data={data})' in out,out
    print('PASS 7 raw STATUS cases, including no local sample with kernel zeros')
    runtime=d/'runtime'
    runtime.mkdir(mode=0o700)
    stats=runtime/'app-dirs.v1'
    (d/'data/system').mkdir(parents=True)
    (d/'data/system/packages.list').write_text('example.demo 10000 0\n')
    app=d/'data/app'
    app.mkdir()
    bases=[d/'data'/x for x in ('user/0','user/10','user_de/0')]
    for root in bases: root.mkdir(parents=True)
    def measure(n,apk,data):
        out=run(n,'measure')
        assert out==f'{apk} {data};'*2,(n,out)
        status=run(17,'status')
        assert f'apk_dirs={apk} data_dirs={data}\n' in status,status
        assert 'last_scan (raw_apk=6 raw_data=42)' in status,status
    measure(30,0,0)
    assert 'no_sample' in run(0,'status')
    assert 'no_sample' in run(14,'status',rc=1)
    for root in bases: (root/'example.demo').mkdir()
    other=app/'example.demo-empty'
    other.mkdir()
    lib=other/'lib/arm64'
    lib.mkdir(parents=True)
    (lib/'x.so').touch()
    blank=app/'example.demo-blank'
    blank.mkdir()
    (blank/'link.apk').symlink_to(lib/'x.so')
    measure(30,0,3)
    pkg=app/'example.demo-one'
    pkg.mkdir()
    (pkg/'base.apk').touch()
    split=pkg/'split.apk'
    split.touch()
    measure(30,1,3)
    stamp=stats.stat().st_ino
    measure(30,1,3)
    assert stats.stat().st_ino==stamp
    inode=split.stat().st_ino
    split=split.rename(other/'split.apk')
    assert split.stat().st_ino==inode
    measure(30,2,3)
    measure(31,2,'partial(2)')
    measure(32,2,'unavailable')
    measure(33,2,'unavailable')
    measure(34,2,'partial(0)')
    measure(30,2,3)
    (d/'data/user/10/example.demo').rmdir()
    (d/'data/user/10').rmdir()
    (d/'data/user/10').symlink_to(bases[0])
    measure(30,2,2)
    (d/'data/user/10').unlink()
    (d/'data/user/0').rename(d/'data/data')
    measure(30,2,2)
    print('PASS directory fixtures: cold/warm, real zero, split, empty, library, stable inode move, partial, EIO, EACCES, recovery, aliases and fallback')
    for bad in ['2 3','2 3\nmore\n','2 4294967296\n','2 partial(-1)\n','partial(1) 2\n','3 03\n']:
        stats.write_text(bad)
        assert 'no_sample' in run(17,'status')
    stats.unlink()
    real.write_text('2 9\n')
    stats.symlink_to(real)
    assert 'no_sample' in run(17,'status')
    stats.unlink()
    stats.write_text('2 9\n')
    assert 'apk_dirs=2 data_dirs=9' in run(17,'status')
    runtime.chmod(0o755)
    assert 'no_sample' in run(17,'status')
    print('PASS malformed, linked or non-private statistics are not displayed')
