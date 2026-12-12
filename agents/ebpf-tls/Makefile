CLANG ?= clang
CC ?= cc
MULTIARCH_TRIPLE := $(strip $(shell gcc -print-multiarch 2>/dev/null))
MULTIARCH_CANDIDATES := $(if $(MULTIARCH_TRIPLE),/usr/include/$(MULTIARCH_TRIPLE),) /usr/include/$(shell uname -m)-linux-gnu
MULTIARCH_ASM_H := $(firstword $(wildcard $(addsuffix /asm/types.h,$(MULTIARCH_CANDIDATES))))
BPF_INCLUDES := $(if $(MULTIARCH_ASM_H),-idirafter $(patsubst %/asm/types.h,%,$(MULTIARCH_ASM_H)),)
BPF_CFLAGS ?= -O2 -g -target bpf -Wall -Wextra -Werror
COLLECTOR_CFLAGS ?= -O2 -Wall -Wextra -Werror
TARGET := pqcanary_ebpf_tls.o
COLLECTOR := pqcanary-ebpf-collector

.PHONY: all clean

all: $(TARGET) $(COLLECTOR)

$(TARGET): pqcanary_ebpf_tls.c
	$(CLANG) $(BPF_CFLAGS) $(BPF_INCLUDES) -c $< -o $@

$(COLLECTOR): pqcanary_ebpf_collector.c
	$(CC) $(COLLECTOR_CFLAGS) $< -o $@

clean:
	rm -f $(TARGET) $(COLLECTOR)

