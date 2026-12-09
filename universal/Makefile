CC ?= cc
CFLAGS ?= -std=c99 -O2 -Wall -Wextra
LDFLAGS ?= -lpthread

CORE_SRCS = src/opt_util.c src/opt_platform.c src/opt_diag.c src/opt_modules.c src/opt_fleet.c src/opt_tui.c src/opt_server.c
SRCS = $(CORE_SRCS) src/opt_main.c
TEST_SRCS = $(CORE_SRCS) tests/opt_tests.c
TARGET = optimizer-uni
BARE_TARGET = optimizer-uni-bare
TEST_TARGET = opt_tests

.PHONY: all bare test clean

all: $(TARGET)

$(TARGET): $(SRCS) src/opt_types.h
	$(CC) $(CFLAGS) -o $(TARGET) $(SRCS) $(LDFLAGS)

bare: $(SRCS) src/opt_types.h
	$(CC) -std=c99 -O2 -Wall -Wextra -DOPT_BARE_C99 -o $(BARE_TARGET) $(SRCS)

$(TEST_TARGET): $(TEST_SRCS) src/opt_types.h
	$(CC) $(CFLAGS) -o $(TEST_TARGET) $(TEST_SRCS) $(LDFLAGS)

test: $(TARGET) bare $(TEST_TARGET)
	./$(TEST_TARGET)
	./$(TARGET) --version
	./$(TARGET) info --json
	./$(TARGET) capabilities --json
	./$(TARGET) hardware --json
	./$(TARGET) diagnose --fast --parallel=4 --json
	./$(TARGET) autofix --dry-run --fast --json
	./$(BARE_TARGET) info --json
	./$(BARE_TARGET) diagnose --fast --json

clean:
	rm -f $(TARGET) $(BARE_TARGET) $(TEST_TARGET) *.obj *.exe
