CLANG ?= clang
MULTIARCH_TRIPLE := $(strip $(shell gcc -print-multiarch 2>/dev/null))
MULTIARCH_CANDIDATES := $(if $(MULTIARCH_TRIPLE),/usr/include/$(MULTIARCH_TRIPLE),) /usr/include/$(shell uname -m)-linux-gnu
MULTIARCH_ASM_H := $(firstword $(wildcard $(addsuffix /asm/types.h,$(MULTIARCH_CANDIDATES))))
BPF_INCLUDES := $(if $(MULTIARCH_ASM_H),-idirafter $(patsubst %/asm/types.h,%,$(MULTIARCH_ASM_H)),)
BPF_CFLAGS ?= -O2 -g -target bpf -Wall -Wextra -Werror
TARGET := pqcanary_ebpf_tls.o

.PHONY: all clean

all: $(TARGET)

$(TARGET): pqcanary_ebpf_tls.c
	$(CLANG) $(BPF_CFLAGS) $(BPF_INCLUDES) -c $< -o $@

clean:
	rm -f $(TARGET)

