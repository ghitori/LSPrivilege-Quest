# Quest 3 UAR fixed-offset config generator

- `roms.tsv` / `roms.txt` list Quest 3 ROMs from build `51943020036500520` onward.
- `generate_quest3_uar_configs.sh` / `.bat` selectively download only the `boot`
  payload area, recover the ARM64 kernel ELF with `vmlinux-to-elf`, parse
  symbols and BTF, and write one config per **internal ROM build id**:
  `configs/uar143466-quest3-<build-id>.conf`.
- Every ROM build is parsed independently and matched in the app by
  `build_id = "<build-id>"` (Android `Build.VERSION.INCREMENTAL`) plus its
  kernel `uname_exact` release. `configs/summary.tsv` records per-build status
  and fixed field counts; `configs/builds.tsv` maps every build id to its
  kernel release. Builds sharing a kernel release still get separate files so
  build-specific differences are not hidden.
- Runtime-only fields (trace event IDs, slab allocation geometry, exploit
  layout/KASLR constants) use the verified Quest 3 baseline and are marked in
  generated profile comments; verify them on the specific device before use.
- Temporary boot/kernel/ELF files are deleted after each ROM; no full ROM ZIP
  is stored.
