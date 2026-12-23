#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
if ! python3 -c 'import elftools' >/dev/null 2>&1; then
  python3 -m pip install --quiet pyelftools vmlinux-to-elf
fi
if ! command -v vmlinux-to-elf >/dev/null 2>&1; then
  python3 -m pip install --quiet vmlinux-to-elf
fi
exec python3 gen_quest3_uar_configs.py \
  --roms roms.tsv \
  --out-dir configs \
  --work-dir "${WORK_DIR:-/tmp/quest3_uar_cache}" \
  --jobs "${JOBS:-6}" \
  "$@"
