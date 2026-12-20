# UID Network Guard 0.2.0

Build the android15-6.6 LTS KernelSU target on this branch. Its UIDNetworkGuard
artifact contains uid_network_guard.ko and uid_network_guard_ksu_v0.2.0.zip.
Install the inner ZIP with its matching kernel, reboot, then open the matching
API 102 APK as owner and grant it root. LSPosed scope system is optional and
adds active requestNetwork gating on matching framework versions. Queries,
network status and traffic routing remain unchanged.

Check applications that should keep outbound IP access. Applying requires
confirmation and covers the other known third-party UIDs. An empty whitelist
blocks all eligible UIDs. All Allow clears enforcement, preserving the last
applied selections. Selections are stored as package names under a root-only
directory. A reinstalled package with the same name can inherit an exception.
Activation is scoped to the current boot. Reapply after restarting.

The controller reads cmd package list packages -s -U --user 0 and -3 -U.
No partition prefixes are used. System UID membership wins for a shared UID.
The app adds a FLAG_SYSTEM / FLAG_UPDATED_SYSTEM_APP cross-check on apply.
The manager and packages resolving android.net.VpnService are exempt as
whole UIDs, including inactive VPN apps. An advertised service alone can
qualify. The controller validates the expected bitmap before commit. It
serializes updates, backs up KO and framework state and attempts rollback
if activation fails. In case of a broken inventory use All Allow, or as root:

    /data/adb/ksu/bin/busybox sh /data/adb/modules/uid_network_guard/guard.sh off

The KSU service checks package file metadata every 15 seconds and resynchronizes
on changes. New installs or reused UIDs can have a delay before enforcement.
A failed inventory keeps the previous rules and is retried. Refresh reloads
applied selections and discards edits. Reload and apply if device-specific
package events were missed.

Scope: owner profile app UIDs 10000–19999, init_net, IPv4/IPv6 LOCAL_OUT with
a full socket. This includes local IP traffic. Other users, isolated UIDs,
delegated traffic, proxy/service UIDs and sockets with no attributable owner
are outside these rules. This is an opt-in firewall, not a VPN classifier.
Test the actual ROM and matching kernel before relying on it.
