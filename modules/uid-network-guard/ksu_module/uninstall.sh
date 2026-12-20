#!/system/bin/sh
# Clear the optional LSP policy even if the module was not loaded.
settings delete global uid_network_guard_v1 >/dev/null 2>&1 || :
rmmod uid_network_guard >/dev/null 2>&1 || :
