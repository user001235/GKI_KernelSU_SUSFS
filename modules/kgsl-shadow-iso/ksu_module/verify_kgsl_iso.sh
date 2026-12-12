#!/system/bin/sh
# Standalone on-device verification script for kgsl_shadow_iso
# Run as root (e.g. MT Manager terminal): sh /data/adb/modules/kgsl_shadow_iso/verify_kgsl_iso.sh

BB="/data/adb/ksu/bin/busybox"
STATUS="/proc/kgsl_shadow_iso/status"

echo "=== 1. Module & Kernel Status ==="
if ! "$BB" grep -q '^kgsl_shadow_iso ' /proc/modules 2>/dev/null; then
    echo "[FAIL] kgsl_shadow_iso is NOT loaded."
    dmesg | "$BB" grep -i kgsl_shadow_iso | "$BB" tail -n 20
    exit 1
fi
echo "[OK] kgsl_shadow_iso loaded in /proc/modules"

if [ -r "$STATUS" ]; then
    echo ""
    echo "=== 2. /proc/kgsl_shadow_iso/status ==="
    "$BB" cat "$STATUS"
fi

echo ""
echo "=== 3. Active Memstore Leakage Check (root vs uid=10000) ==="
if command -v python3 >/dev/null 2>&1; then
    PY_PROBE='
import fcntl, mmap, os, struct, time
KGSL_PROP_DEVICE_SHADOW = 0x02
IOCTL_KGSL_DEVICE_GETPROPERTY = 0xc0180902
fd = os.open("/dev/kgsl-3d0", os.O_RDWR)
buf = bytearray(24)
val = bytearray(24)
# struct kgsl_device_getproperty { u32 type; pad; void* value; size_t sizebytes; }
import ctypes
val_arr = (ctypes.c_ubyte * 24)()
req = struct.pack("IIQQ", KGSL_PROP_DEVICE_SHADOW, 0, ctypes.addressof(val_arr), 24)
fcntl.ioctl(fd, IOCTL_KGSL_DEVICE_GETPROPERTY, req)
gpuaddr, size, flags = struct.unpack("QQI", bytes(val_arr[:20]))
mm = mmap.mmap(fd, size, mmap.MAP_SHARED, mmap.PROT_READ, offset=gpuaddr)
def read_slots():
    data = mm[:size]
    out = {}
    for s in range(size // 40):
        sop, _, eop, _, ret = struct.unpack_from("<IIIII", data, s * 40)
        if sop or ret:
            out[s] = (sop, ret)
    return out
a = read_slots()
time.sleep(0.3)
b = read_slots()
active = [(s, b[s][0] - a.get(s, (0,0))[0], b[s][1] - a.get(s, (0,0))[1])
          for s in b if b[s] != a.get(s, (0,0))]
print(f"uid={os.getuid()} gpuaddr=0x{gpuaddr:x} size={size} non_zero_slots={len(b)} active_300ms={active}")
mm.close()
os.close(fd)
'
    echo "[Root UID=0 baseline (should see real memstore)]:"
    python3 -c "$PY_PROBE"
    echo "[Untrusted UID=10000 isolated (should show non_zero_slots=0 active_300ms=[])]:"
    su 10000 -c "python3 -c \"$PY_PROBE\"" 2>/dev/null || \
        "$BB" setuidgid 10000 python3 -c "$PY_PROBE"
else
    echo "[INFO] python3 not found; check hits_* counters in /proc/kgsl_shadow_iso/status after launching any app."
fi

echo ""
echo "=== 4. Post-Test Hit Counters ==="
[ -r "$STATUS" ] && "$BB" grep -E '^(hits_|active_isolated_mms|page_pool_free)' "$STATUS"
