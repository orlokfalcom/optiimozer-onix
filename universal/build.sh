#!/bin/sh
set -eu

CC="${CC:-cc}"
CORE_SRCS="src/opt_util.c src/opt_platform.c src/opt_diag.c src/opt_modules.c src/opt_fleet.c src/opt_tui.c src/opt_server.c"

echo "[BUILD] Compiling native POSIX binary (optimizer-uni)..."
$CC -std=c99 -O2 -Wall -Wextra -o optimizer-uni $CORE_SRCS src/opt_main.c -lpthread

echo "[BUILD] Compiling bare ISO C99 binary (optimizer-uni-bare)..."
$CC -std=c99 -O2 -Wall -Wextra -DOPT_BARE_C99 -o optimizer-uni-bare $CORE_SRCS src/opt_main.c

echo "[BUILD] Compiling C99 unit test runner (opt_tests)..."
$CC -std=c99 -O2 -Wall -Wextra -o opt_tests $CORE_SRCS tests/opt_tests.c -lpthread

echo "[TEST] Running unit tests and CLI smoke tests..."
./opt_tests
./optimizer-uni --version
./optimizer-uni info --json
./optimizer-uni diagnose --fast --parallel=4 --json
./optimizer-uni-bare info --json
./optimizer-uni-bare diagnose --fast --json
echo "[OK] Universal C99 build and all tests passed."
