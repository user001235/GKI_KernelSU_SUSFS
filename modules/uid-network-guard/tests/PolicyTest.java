package dev.local.uidnetworkguard;
import java.util.*;
public final class PolicyTest {
    public static void main(String[] args) {
        String empty=Policy.encode(Set.of());
        if (empty.length()!=2500 || !Policy.valid(empty) || Policy.blocked(empty,10000)) throw new AssertionError("empty");
        String m=Policy.encode(Set.of(10000,10003,10004,19999));
        if (!m.startsWith("91") || !m.endsWith("8") || !Policy.valid(m)) throw new AssertionError("wire format");
        for (int i=9999;i<=20000;i++) if (Policy.blocked(m,i)!=Set.of(10000,10003,10004,19999).contains(i)) throw new AssertionError("uid "+i);
        if (Policy.valid("g"+empty.substring(1)) || Policy.valid(empty.substring(1))) throw new AssertionError("invalid mask");
        try { Policy.encode(Set.of(9999)); throw new AssertionError("invalid uid"); } catch (IllegalArgumentException correct) { }
        Set<Integer> all=new HashSet<>(); for(int i=10000;i<20000;i++) all.add(i);
        if (!Policy.encode(all).equals("f".repeat(2500))) throw new AssertionError("full range");
        Random rng = new Random(17);
        for(int t=0;t<100;t++) { Set<Integer> uids=new HashSet<>(); for(int n=0;n<500;n++) uids.add(10000+rng.nextInt(10000)); String x=Policy.encode(uids); for(int i=10000;i<20000;i++) if (Policy.blocked(x,i)!=uids.contains(i)) throw new AssertionError("random "+t+":"+i); }
        for (String n:List.of("getProxyForNetwork","getGlobalProxy","getDefaultProxy","setGlobalProxy"))
            if (Policy.isQuery(n)) throw new AssertionError("blocked startup proxy lookup: "+n);
        System.out.println("PASS: app startup and global/default proxy APIs are not restricted");
        for (String n:List.of("requestNetwork","pendingRequestForNetwork","releaseNetworkRequest","setGlobalProxy","reportNetworkConnectivity"))
            if (Policy.isQuery(n)) throw new AssertionError("active operation "+n);
        for (String n:List.of("getActiveNetwork","getNetworkCapabilities","getAllNetworks","getLinkProperties"))
            if (!Policy.isQuery(n)) throw new AssertionError("metadata "+n);
        if (!Policy.passive("LISTEN") || !Policy.passive("TRACK_DEFAULT") || Policy.passive("REQUEST") ||
            Policy.passive("BACKGROUND_REQUEST") || Policy.passive("UNKNOWN")) throw new AssertionError("callback type");
        if (!Policy.inForce("7:"+m,7,10000) || Policy.inForce("7:"+m,8,10000) ||
            Policy.inForce("7:"+m,7,10001) || Policy.inForce("7:"+m,7,1000) ||
            Policy.inForce("7:"+m,7,110000) || Policy.inForce(null,7,10000)) throw new AssertionError("boot or UID");
        System.out.println("PASS: metadata-only selectors, passive callback types, boot and UID isolation");
        System.out.println("PASS: mask boundaries, invalid input, all UIDs, 100 randomized round trips");
    }
}
