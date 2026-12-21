# UID Network Query Guard 0.3.1

0.3.1 leaves the two HTTP proxy getters alone because application startup
depends on reading the real default proxy. The manager reports disagreements
between native and framework rules. Allow All attempts to clear both even if
one is unavailable. A failed cleanup is retried by the KSU service while
running. A matching stored mask does not attest that LSPosed hooks loaded.
The 0.3.0 GKI patch and KO binary interface are unchanged. Use the 0.3.1
manager and KSU scripts for the full fix, then reboot to reload system_server.

This replaces the 0.2 firewall. Never pair the two versions. If the old
firewall was in use, select All Allow there first, remove the old manager,
replace its KSU package and boot the matching new kernel. Install this API 102
APK, enable LSPosed scope system, reboot, grant root to the manager, then
select packages allowed to read metadata. Confirm to restrict other eligible
UIDs. Selections persist, activation expires across reboots. All Allow keeps
the last applied list. A different CI debug signing certificate may require
uninstalling an earlier APK before installation.

The KSU controller obtains system and third-party UID maps with cmd package
list packages -s/-3 -U --user 0. A system member protects the entire UID.
The app supplements this with FLAG_SYSTEM and FLAG_UPDATED_SYSTEM_APP.
The manager and packages resolving android.net.VpnService are exempt, even
when inactive. The whitelist uses package names, so a reinstall of the
same name can inherit permission. A 15-second metadata poll triggers PMS
resync after app changes. Only owner UIDs 10000–19999 are covered.

FrameworkGate checks the original Binder UID for the explicit ConnectivityService
getter list in Policy.java. Restricted calls raise SecurityException. Passive
Messenger deliveries on matching Android 16 implementations are checked by
recipient UID and request type. Active requests, their callbacks, traffic,
routing and DNS configuration are left alone. No synthetic network is returned.
Services with incompatible signatures, PendingIntent delivery, active callbacks,
cached data, other services, OEM APIs and remote IP/ASN inference are outside
this scope. Some clients stop networking or throw when access is denied.

The android15-6.6 LTS KernelSU build installs explicit source-level checks in
read-only rtnetlink, network interface ioctls, selected procfs and sysfs reads.
The new built-in access point is inert without its matching policy KO. The KO
checks the UID bitmap and records denied queries. A denial returns EACCES.
No traffic filtering or change to existing KMI allowlists is required.
The module refuses to load without this dedicated check point. Install the
inner uid_network_guard_ksu_v0.3.1.zip from the UIDNetworkGuard artifact.
The counter in the app tracks native denials only. LSPosed installation status
is logged under UidNetworkQuery in system_server.

To disable both policy layers as root with the matching module loaded:

    /data/adb/ksu/bin/busybox sh /data/adb/modules/uid_network_guard/guard.sh query-v3 off
