# GKI 382 integration

The vendored files are the reviewed LKM-PathMask 2.9.6 R4 source archive
(SHA-256: bb36305665c983f20b4d9e53e661db8020de9a07f74d6e7b3d0f0f7b116ec483).
The original three upstream workflow definitions are intentionally omitted;
this repository uses its own GKI workflow and publishes no upstream releases.
The kernel source, configuration defaults, WebUI and tests are from the reviewed R4 archive.
The Kleaf adapters live here so the original standalone build stays intact.

The 382 workflow builds all three external modules against the same
android15-6.6 LTS KernelSU GKI target as the existing modules. The pinned
KMSDK and KallRecon sources are fetched by the original dependency script
before Bazel starts. Outputs are checked against the built Image's release
and packaged together in a separate KernelSU ZIP with no upstream update
channel. No modules are added to the built-in kernel or automatically loaded
by the GKI build. The four existing modules and their compatibility patches
are retained; runtime interactions between separately installed modules are
left to the device owner.
