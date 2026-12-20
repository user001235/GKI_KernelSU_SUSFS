# UID Network Guard 0.1.0

An opt-in outbound network access firewall for Android 16, GKI android15-6.6.
It operates on traffic, not on the appearance of the network: VPN transport,
interface information, routes, proxy configuration and network callbacks are
not forged, filtered or hidden. The LSPosed API 102 component optionally rejects
an explicitly blocked UID's **active** `requestNetwork` requests only; it leaves
queries, default-network callbacks, passive listeners and permitted requests
alone. OEM signature/classloader differences cause the optional gate to skip.

## Installation and control

1. Use the matching clean Android GKI android15-6.6 kernel build tree. The
   supplied `src/BUILD.bazel` describes the external Kleaf module, and
   `src/Makefile` is provided for an already configured kernel output. Build
   with the same configuration, compiler, module ABI and Module.symvers as
   the installed kernel; verify vermagic and module-load support. The
   `ksu_module/` directory is a staging template: include the matching
   `uid_network_guard.ko` alongside `module.prop` before creating an
   installable zip. Never force-load a mismatched module.
2. Build the separate manager APK from `manager/` (`gradle :app:assembleDebug`,
   JDK 17, Gradle 8.11.1, Android SDK 36), then install it. Enable the optional
   LSPosed scope `system` (API 102) and reboot only if framework request gating
   is wanted. Normal management works without LSPosed.
3. Open the manager and grant root. Select the apps you want to disconnect,
   apply, and verify both the observed connection and the drop counter. App
   lists are grouped by UID. System apps, manager and detected VPN service
   UIDs are excluded. Only owner-profile ordinary app UIDs 10000–19999 are
   implemented in this version. Recheck policies after installing/uninstalling
   apps, because UIDs can be reassigned. Use “全放行” to restore networking.
4. For VPN outage / early boot protection, configure Android's always-on VPN
   and **Block connections without VPN** in the system VPN settings. This
   is the actual platform enforcement for VPN lockdown; this module is not a
   VPN traffic classifier or substitute for platform lockdown.

## Design and limitations

- Netfilter LOCAL_OUT IPv4 and IPv6 in init_net, normal socket UID only. App
  traffic via proxies / other UIDs, system services, other namespaces, isolated
  processes, and packets with no identifiable full socket are outside the KO
  rule. This is intentionally not represented as a complete network kill switch.
- Empty bitmap by default, no policy loaded before user confirmation, no default
  blocking. The 2,500-digit lowercase hex mask is replaced atomically, with one
  bit per UID; root-only sysfs. `dropped_packets` is an actual packet counter.
- Optional framework policy uses a boot-count-qualified setting, synchronized by
  the manager after positive KO verification. Do not manually change one side
  alone. On uninstall it is removed. Policies do not persist over reboot;
  there is no claim of startup packet blocking from this module.
- Unload/remove only through normal KernelSU/module controls. If undesired
  framework gating survives a manual KO unload, clear the global setting
  `uid_network_guard_v1` via root and reboot/disable the optional LSPosed scope.
- Hardware / ABI and OEM-specific LSPosed compatibility need device validation.
  Integrated into the GKI android15-6.6 LTS KernelSU build. The fourth external
  Kleaf target uses the same kernel build and emits a separately uploaded KO and
  KernelSU ZIP after checking the image release against the module vermagic.

## Tests

Run `python3 tests/test_mask.py` (requires gcc) for the actual C mask parser
and a portable stand-in for kernel bitmap primitives. Compile `Policy.java`
and `tests/PolicyTest.java` with Java 17 and run
`dev.local.uidnetworkguard.PolicyTest`. Tests cover boundary UIDs, invalid
input, full mask, and random round trips. They are host tests, not device tests.
