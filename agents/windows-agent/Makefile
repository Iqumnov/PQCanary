WIN_CC ?= x86_64-w64-mingw32-gcc
CFLAGS ?= -shared -O2 -Wall -Wextra -Werror
TARGET := pqcanary_win_agent.dll

.PHONY: all clean

all: $(TARGET)

$(TARGET): pqcanary_win_agent.c
	$(WIN_CC) $(CFLAGS) $< -o $@

clean:
	rm -f $(TARGET)

