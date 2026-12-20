package dev.local.uidnetworkguard;

import java.util.Set;

/** Shared wire format. UID 10000 is the low bit of the first digit. */
final class Policy {
    static final int FIRST = 10000, END = 20000, DIGITS = 2500;
    static final String KEY = "uid_network_guard_v1";
    static final String SYSFS = "/sys/module/uid_network_guard/parameters/block_mask";
    static final String STATS = "/sys/module/uid_network_guard/parameters/dropped_packets";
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
