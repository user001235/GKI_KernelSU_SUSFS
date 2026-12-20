# Checks
Run python3 tests/test_mask.py and python3 tests/test_guard.py from this folder.
The C harness runs the actual parser with stubbed kernel primitives. The controller
tests use temporary simulated package, sysfs and settings endpoints. The standalone
APK workflow also runs PolicyTest.java, builds, verifies the APK signature and
compares all three META-INF/xposed descriptors with the source files.

Device checks: use a matching GKI image and module. Check module load, add one
test package to the whitelist, verify direct IPv4 and IPv6 requests from selected
and unselected UIDs, verify the drop counter, test new package synchronization,
All Allow, then reboot and confirm the whitelist is retained but inactive.
