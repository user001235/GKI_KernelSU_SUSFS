package dev.local.uidnetworkguard;

import java.util.Set;

/** Shared wire format. UID 10000 is the low bit of the first digit. */
final class Policy {
    static final int FIRST = 10000, END = 20000, DIGITS = 2500;
    static final String KEY = "uid_network_query_v3";
    static final String SYSFS = "/sys/module/uid_network_guard/parameters/query_mask";
    static final String STATS = "/sys/module/uid_network_guard/parameters/denied_queries";
    static boolean isQuery(String name) {
        switch(name) {
            case "getActiveNetwork": case "getActiveNetworkInfo": case "getNetworkInfo":
            case "getNetworkForType": case "getAllNetworkInfo": case "getAllNetworks":
            case "getDefaultNetworkCapabilitiesForUser": case "getNetworkCapabilities":
            case "getActiveLinkProperties": case "getLinkPropertiesForType": case "getLinkProperties":
            // ActivityThread reads the default proxy while binding the application.
            // All proxy lookups must run normally, including before Application.onCreate.
            case "isActiveNetworkMetered":
                return true;
            default: return false;
        }
    }
    static boolean passive(String type) {
        return "LISTEN".equals(type) || "LISTEN_FOR_BEST".equals(type) ||
               "TRACK_DEFAULT".equals(type) || "TRACK_SYSTEM_DEFAULT".equals(type);
    }
    static boolean inForce(String entry,int boot,int uid) {
        if (boot<0 || entry==null || uid<FIRST || uid>=END) return false;
        String prefix=boot+":";
        if(entry.length()!=prefix.length()+DIGITS || !entry.startsWith(prefix)) return false;
        int offset=uid-FIRST, d=digit(entry.charAt(prefix.length()+offset/4));
        return d>=0 && (d & (1 << (offset%4)))!=0;
    }
    static boolean valid(String s) {
        if (s == null || s.length() != DIGITS) return false;
        for (int i = 0; i < s.length(); i++) if (digit(s.charAt(i)) < 0) return false;
        return true;
    }
    private static int digit(char c) {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        return -1;
    }
    static boolean blocked(String mask, int uid) {
        if (uid < FIRST || uid >= END || mask == null || mask.length() != DIGITS) return false;
        int offset = uid - FIRST, d = digit(mask.charAt(offset / 4));
        return d >= 0 && (d & (1 << (offset % 4))) != 0;
    }
    static String encode(Set<Integer> uids) {
        int[] digits = new int[DIGITS];
        for (int uid : uids) {
            if (uid < FIRST || uid >= END) throw new IllegalArgumentException("Unsupported UID");
            int offset = uid - FIRST;
            digits[offset / 4] |= 1 << (offset % 4);
        }
        StringBuilder b = new StringBuilder(DIGITS);
        for (int d : digits) b.append("0123456789abcdef".charAt(d));
        return b.toString();
    }
}
