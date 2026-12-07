CC     ?= gcc
CFLAGS ?= -O2 -Wall -Wextra
CLANG  ?= clang
ARCH_INC := /usr/include/$(shell uname -m)-linux-gnu

all: kvstore loadgen bpf

kvstore: kvstore.c
	$(CC) $(CFLAGS) -pthread -o $@ $<

loadgen: loadgen.c
	$(CC) $(CFLAGS) -pthread -o $@ $< -lm

# ---- Étapes 3 et 4 : programmes eBPF + loader + test ----
BPF_CFLAGS = -O2 -g -target bpf -D__TARGET_ARCH_$(shell uname -m | sed 's/x86_64/x86/;s/aarch64/arm64/') \
             -Wall -Wno-unused-value -Wno-pointer-sign -Wno-compare-distinct-pointer-types \
             -I$(ARCH_INC)

bpf: bmc_pass.bpf.o bmc_cache.bpf.o bmc.bpf.o bmc_loader bmc_test

%.bpf.o: %.bpf.c bmc_common.h bmc_xdp.h
	$(CLANG) $(BPF_CFLAGS) -c $< -o $@

bmc_loader: bmc_loader.c bmc_common.h
	$(CC) $(CFLAGS) -o $@ $< -lbpf -lelf -lz

bmc_test: bmc_test.c bmc_common.h
	$(CC) $(CFLAGS) -o $@ $< -lbpf -lelf -lz

# ---- Tests ----
test: kvstore
	./run_tests.sh

clean:
	rm -f kvstore loadgen bmc_loader bmc_test *.bpf.o

.PHONY: all bpf test clean
