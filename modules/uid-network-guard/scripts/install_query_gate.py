"""Add the explicit, read-only UID access checks to the android15-6.6 build tree."""
import pathlib, re, sys
root=pathlib.Path(sys.argv[1]).resolve()
src=pathlib.Path(__file__).resolve().parents[1]/'gki'
edits={}
def insert(path, fn, before, code):
    p=root/path
    s=edits.get(p) or p.read_text()
    tag='/* UID Network Guard: '+fn+' */'
    if tag in s: return
    matches=list(re.finditer(r'(?m)^static\s+(?:long|int|ssize_t)\s+'+fn+r'\s*\([^;{}]*\)\s*\n\{\n',s))
    if len(matches)!=1: raise RuntimeError('unexpected definition count: '+fn)
    a=matches[0].end()
    b=s.index('\n}',a)
    at=s.index('\n\t'+before,a-1,b)+1
    s=s[:at]+'\t'+tag+'\n'+code+'\n'+s[at:]
    inc='#include <linux/uid_netquery.h>\n'
    if inc not in s:
        i=s.index('#include <linux/')
        s=s[:i]+inc+s[i:]
    edits[p]=s
deny='\tif (uid_netquery_denied())\n\t\treturn -EACCES;\n'
def switch(expr, cases):
    return '\tswitch ('+expr+') {\n'+''.join('\tcase '+c+':\n' for c in cases.split())+'\t\tif (uid_netquery_denied())\n\t\t\treturn -EACCES;\n\t\tbreak;\n\tdefault:\n\t\tbreak;\n\t}\n'
insert('net/core/rtnetlink.c','rtnetlink_rcv_msg','type = nlh->nlmsg_type;',switch('nlh->nlmsg_type','RTM_GETLINK RTM_GETADDR RTM_GETROUTE RTM_GETRULE RTM_GETNEIGH RTM_GETSTATS'))
ioctl=switch('cmd','SIOCGIFCONF SIOCGIFNAME SIOCGIFINDEX SIOCGIFFLAGS SIOCGIFADDR SIOCGIFDSTADDR SIOCGIFBRDADDR SIOCGIFNETMASK SIOCGIFMTU SIOCGIFHWADDR')
insert('net/socket.c','sock_ioctl','sock = file->private_data;',ioctl)
insert('net/socket.c','compat_sock_ioctl','sk = sock->sk;',ioctl)
insert('net/core/net-procfs.c','dev_seq_show','if (v == SEQ_START_TOKEN)',deny)
insert('net/ipv4/fib_trie.c','fib_route_seq_show','if (v == SEQ_START_TOKEN)',deny)
insert('net/ipv4/fib_trie.c','fib_trie_seq_show','if (IS_TRIE',deny)
insert('net/ipv6/ip6_fib.c','ipv6_route_native_seq_show','if (rt->nh)',deny)
insert('net/ipv6/addrconf.c','if6_seq_show','seq_printf(',deny)
for name, anchor in [('netdev_show','read_lock('),('netstat_show','WARN_ON('),('address_show','read_lock('),('iflink_show','return sysfs_emit('),('operstate_show','operstate = READ_ONCE('),('carrier_show','if (netif_running(')]:
    insert('net/core/net-sysfs.c',name,anchor,deny)
make=root/'net/core/Makefile'
if 'uid_netquery.o' not in make.read_text(): edits[make]=make.read_text().rstrip()+'\n\nobj-y += uid_netquery.o\n'
for name, target in [('uid_netquery.c','net/core'),('uid_netquery.h','include/linux')]:
    p=root/target/name
    if p.exists() and p.read_text()!=(src/name).read_text(): raise RuntimeError('conflicting source '+name)
    edits[p]=(src/name).read_text()
for p,body in edits.items():
    p.parent.mkdir(parents=True,exist_ok=True)
    p.write_text(body)
print('UID Network Guard: read-only query gates ready')
