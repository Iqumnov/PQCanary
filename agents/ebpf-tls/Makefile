CLANG ?= clang
BPF_CFLAGS ?= -O2 -g -target bpf -Wall -Wextra -Werror
TARGET := pqcanary_ebpf_tls.o

.PHONY: all clean

all: $(TARGET)

$(TARGET): pqcanary_ebpf_tls.c
	$(CLANG) $(BPF_CFLAGS) -c $< -o $@

clean:
	rm -f $(TARGET)

