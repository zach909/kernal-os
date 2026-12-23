#!/bin/sh
# runtime.c -> source/tr_runtime.py, then the seven apps. Needs gcc; only after a change to runtime.c.
set -e
cd "$(dirname "$0")"
made=$(gcc -S -Os -std=gnu11 -Wall -Werror -masm=intel -ffreestanding -fno-builtin -fpie -fvisibility=hidden \
    -fno-jump-tables -fno-stack-protector -fno-asynchronous-unwind-tables -fcf-protection=none -fno-ident \
    -fno-toplevel-reorder -fno-tree-loop-distribute-patterns -mno-avx -mincoming-stack-boundary=3 -o - runtime.c)
printf '%s\n' "$made" | python3 -B build.py
python3 -B write.py
