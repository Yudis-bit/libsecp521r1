#!/usr/bin/env bash
# Run true EXHAUSTIVE_TEST_ORDER (7, 17, 61) across BOTH 64-bit (int128) and
# 32-bit (field_21x25 / int64) backends, standalone ASan/UBSan fuzzer, and
# real clang libFuzzer smoke when clang is available.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT"

echo "=== [1/4] EXHAUSTIVE_TEST_ORDER (7, 17, 61) on default 64-bit field_9x58 ==="
make -C p521 clean
make -C p521 check-exhaustive-orders

echo "=== [2/4] EXHAUSTIVE_TEST_ORDER (7, 17, 61) on portable 32-bit field_21x25 ==="
make -C p521 clean
make -C p521 CFLAGS="-O2 -DUSE_FORCE_WIDEMUL_INT64" check-exhaustive-orders

echo "=== [3/4] Standalone ASan/UBSan fuzzer (halt_on_error=1) ==="
make -C p521 clean
make -C p521 check-fuzz

echo "=== [4/4] Real clang libFuzzer smoke (-runs=5000) ==="
if command -v clang >/dev/null 2>&1; then
    make -C p521 fuzz-libfuzzer
else
    echo "clang not installed; skipping libFuzzer smoke"
fi

make -C p521 clean
echo "check_fuzz_exhaustive: ALL EXHAUSTIVE & FUZZING CHECKS PASSED."
