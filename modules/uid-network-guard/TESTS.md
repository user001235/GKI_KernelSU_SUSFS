# Host checks

- C wire-format parser/getter: 105 cases, with 100 randomized masks, empty/full
  mask, boundary bits, and invalid writes preserving the old mask (portable
  harness invokes verbatim parser/getter code; kernel locks/bitmap ops stubbed).
- Android resource and manifest XML parse: PASS.
- KernelSU wrapper shell syntax (bash -n): PASS.
- Java unit test supplied but not executed: javac unavailable on this machine.
- APK, exact target KO, Kleaf and on-device testing: pending. This environment
  has no Android SDK, full target kernel tree or Java compiler.
