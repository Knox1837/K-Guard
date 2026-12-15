CLANG = clang
GCC = gcc
PYTHON3 = python3

# Added -I. so user-space monitor.c can find kguard.skel.h wherever it is generated
CFLAGS = -g -O2 -D__TARGET_ARCH_x86 -target bpf -Wno-missing-declarations -I./include -I. -I/usr/include/x86_64-linux-gnu
LDFLAGS = -lbpf -lelf -lz -lm

all: monitor

# 1. Compile the eBPF kernel code from src/kernel/
src/kernel/kguard.bpf.o: src/kernel/kguard.bpf.c
	$(CLANG) $(CFLAGS) -c src/kernel/kguard.bpf.c -o src/kernel/kguard.bpf.o

# 2. Generate the skeleton header file
src/user/kguard.skel.h: src/kernel/kguard.bpf.o
	bpftool gen skeleton src/kernel/kguard.bpf.o > src/user/kguard.skel.h

# 3. Generate the sensitive-path keyword table from config/sensitive_paths.yaml
#    (the single source of truth shared with the Python user-space checks)
generated/sensitive_keywords_generated.h: config/sensitive_paths.yaml script/gen_sensitive_keywords_header.py src/user/sensitive_paths.py
	$(PYTHON3) script/gen_sensitive_keywords_header.py generated/sensitive_keywords_generated.h

# 4. Compile the user-space monitor binary using the skeleton
monitor: src/user/kguard.skel.h src/user/monitor.c generated/sensitive_keywords_generated.h
	$(GCC) -O2 -g -Isrc/user -Igenerated src/user/monitor.c -o monitor $(LDFLAGS)

# 5. Clean up all generated artifacts
clean:
	rm -f src/kernel/kguard.bpf.o src/user/kguard.skel.h monitor
	rm -rf generated
