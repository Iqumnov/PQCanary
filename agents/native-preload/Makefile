CC ?= gcc
CFLAGS ?= -shared -fPIC -O2 -Wall -Wextra -Werror
LDFLAGS ?= -ldl
TARGET := libpqcanary_preload.so

.PHONY: all clean

all: $(TARGET)

$(TARGET): pqcanary_preload.c
	$(CC) $(CFLAGS) $< $(LDFLAGS) -o $@

clean:
	rm -f $(TARGET)

