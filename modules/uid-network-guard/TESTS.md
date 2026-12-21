# Verification
Run python3 tests/test_mask.py and python3 tests/test_guard.py. The parser and
native decision use host stubs for kernel primitives. The KSU controller uses
simulated PMS, Settings and sysfs. The APK job runs PolicyTest.java, validates
signing and compares the three LSPosed descriptors with the source.

On a disposable checkout of common run scripts/install_query_gate.py twice and
verify idempotence before Kleaf. The kernel workflow applies this to its current
android15-6.6 LTS common tree. Check actual GKI compilation and boot separately.

On device compare one restricted app and one permitted app. Test direct socket
connections, metadata reads, passive notifications, active requests and the
native query counter separately. Verify recovery with All Allow and reboot.

0.3.1 regression checks include proxy query exclusions, cross-layer state
mismatch, missing module, unwritable kernel control, failed Settings deletion,
pending cleanup and stale retry suppression. On hardware, cold-launch a
restricted app both with and without an HTTP proxy. Verify proxy configuration
is unchanged and check for startup exceptions.
