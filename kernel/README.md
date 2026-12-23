# kernel

`dirty_frag/` contains the Dirty Frag (CVE-2026-43284) helper kernel module source and Makefile.

The module is built against the target kernel tree with the external-module flow, stripped, and bundled under `app/src/main/assets/dirty_frag/<kernel-version>/dirty_frag.ko`. The app selects it by kernel major.minor (for example `5.10`). Generated objects and modules stay outside the source tree.

## License

Files under `kernel/` are licensed under **GPL-2.0-only** ([LICENSE](LICENSE)), matching the Linux kernel license. All other parts of the repository are licensed under **GPL-3.0-or-later** ([../LICENSE](../LICENSE)).
