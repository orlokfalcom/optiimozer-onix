CC ?= cc
CFLAGS ?= -std=c99 -O2 -Wall -Wextra -Iinclude
LDFLAGS ?=
TARGET ?= optimizer-uni
SRCS = src/opt_platform.c src/opt_diag.c src/opt_modules.c src/opt_tui.c src/opt_server.c src/main.c

UNAME_S := $(shell uname -s 2>/dev/null || echo Unknown)
ifeq ($(UNAME_S),Linux)
  CFLAGS += -D_POSIX_C_SOURCE=200809L
  LDFLAGS += -lpthread
else ifeq ($(UNAME_S),Darwin)
  LDFLAGS += -lpthread
else ifeq ($(UNAME_S),FreeBSD)
  LDFLAGS += -lpthread
else ifeq ($(UNAME_S),OpenBSD)
  LDFLAGS += -lpthread
else ifeq ($(UNAME_S),NetBSD)
  LDFLAGS += -lpthread
else ifeq ($(UNAME_S),SunOS)
  LDFLAGS += -lpthread -lsocket -lnsl
else ifeq ($(UNAME_S),Haiku)
  LDFLAGS += -lnetwork
endif

.PHONY: all bare clean test

all: $(TARGET)

$(TARGET): $(SRCS)
	$(CC) $(CFLAGS) -o $(TARGET) $(SRCS) $(LDFLAGS)

# Pure ISO C99 mode (no POSIX/Win32/socket/thread dependencies: DOS, OS/2, AmigaOS, WASI, RTOS)
bare: $(SRCS)
	$(CC) -std=c99 -O2 -Wall -Wextra -DOPT_BARE_C99 -Iinclude -o $(TARGET)-bare $(SRCS)

test: $(TARGET)
	./$(TARGET) info
	./$(TARGET) hardware
	./$(TARGET) diagnose --json

clean:
	rm -f $(TARGET) $(TARGET).exe $(TARGET)-bare $(TARGET)-bare.exe *.obj *.o
