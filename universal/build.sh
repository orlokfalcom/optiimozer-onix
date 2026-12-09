#!/bin/sh
set -eu
CC="${CC:-cc}"
CFLAGS="-std=c99 -O2 -Wall -Wextra -Iinclude"
LDFLAGS=""

case "$(uname -s 2>/dev/null || echo Unknown)" in
  Linux)   CFLAGS="$CFLAGS -D_POSIX_C_SOURCE=200809L"; LDFLAGS="-lpthread" ;;
  Darwin|FreeBSD|OpenBSD|NetBSD|DragonFly) LDFLAGS="-lpthread" ;;
  SunOS)   LDFLAGS="-lpthread -lsocket -lnsl" ;;
  Haiku)   LDFLAGS="-lnetwork" ;;
esac

echo "[1/2] Building native POSIX optimizer-uni..."
$CC $CFLAGS -o optimizer-uni src/opt_platform.c src/opt_diag.c src/opt_modules.c src/opt_tui.c src/opt_server.c src/main.c $LDFLAGS

echo "[2/2] Building strict bare ISO C99 fallback optimizer-uni-bare..."
$CC -std=c99 -O2 -Wall -Wextra -DOPT_BARE_C99 -Iinclude -o optimizer-uni-bare src/opt_platform.c src/opt_diag.c src/opt_modules.c src/opt_tui.c src/opt_server.c src/main.c

echo "Build succeeded: ./optimizer-uni and ./optimizer-uni-bare"
