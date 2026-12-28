# GKI 382 integration

The vendored files are the reviewed LKM-PathMask 2.9.5 R3 source archive
(SHA-256: 275ba5daa11bb608ad2a2895eca724193e24594a9d01c293aad8c1d7dcb4f0f9).
The original three upstream workflow definitions are intentionally omitted;
this repository uses its own GKI workflow and publishes no upstream releases.
The kernel source, configuration defaults and WebUI are unchanged.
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
