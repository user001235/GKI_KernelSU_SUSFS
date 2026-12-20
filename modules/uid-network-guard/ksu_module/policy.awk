# Inputs are snapshots of PMS, never installation path guesses.
function fail() { bad=1; exit 3 }
FILENAME==cfg {
    if (FNR==1) next
    if (NF!=2 || $2 !~ /^[A-Za-z0-9_][A-Za-z0-9_.]*$/) fail()
    if ($1=="A") allow[$2]=1
    else if ($1=="P") { if (mode!="list") protectedPkg[$2]=1 }
    else fail()
    next
}
FILENAME==vpn {
    if ($0=="No services found") { seenVpn++; next }
    if ($0 !~ /^[A-Za-z0-9_.]+\//) fail()
    split($0,c,"/"); protectedPkg[c[1]]=1; seenVpn++; next
}
FILENAME==sys || FILENAME==third {
    if (NF!=2 || $1 !~ /^package:[A-Za-z0-9_.]+$/ || $2 !~ /^uid:[0-9]+$/) fail()
    pkg=substr($1,9); id=substr($2,5)+0
    if (id>=100000) fail()
    if (FILENAME==sys) {
        if (pkg=="android" && id==1000) core=1
        exempt[id]=1; next
    }
    if (pkg=="dev.local.uidnetworkguard") { manager=1; exempt[id]=1 }
    if (id<10000 || id>=20000) next
    if (pkg in protectedPkg) exempt[id]=1
    if (pkg in allow) white[id]=1
    if ((pkg in apps) && apps[pkg]!=id) fail()
    apps[pkg]=id; thirdUid[id]=1; next
}
END {
    if (bad || !core || !seenVpn) exit 3
    if (!manager && mode!="sync") exit 4
    for (pkg in apps) {
        id=apps[pkg]
        if (id in exempt) continue
        print "ROW",id,pkg,((id in white)?1:0) > rows
    }
    hex="0123456789abcdef"
    for (i=10000;i<20000;i+=4) {
        n=0
        for (j=0;j<4;j++) {
            id=i+j
            if (manager && (id in thirdUid) && !(id in exempt) && !(id in white)) n+=(j==0?1:(j==1?2:(j==2?4:8)))
        }
        printf "%s",substr(hex,n+1,1)
    }
    printf "\n"
    if (!manager) print "stop" > removed
}
