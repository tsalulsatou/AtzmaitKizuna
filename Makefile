# Build AtzmaitKizuna PoC
#
#   make            build both static musl binaries into build/
#   make target     build only the target-side binary  (build/target_rs)
#   make attacker   build only the attacker-side binary (build/attacker_rs)
#   make check      verify the built binaries
#   make clean
#
# Kernel offsets are relative to _stext. Override them for another build, e.g.
#   make OFF_COMMIT_CREDS=0xd39d0 OFF_INIT_CRED=0x1a5ba00
#
# SPDX-License-Identifier: MIT

RUSTC    ?= rustc
OUT      ?= build

TARGET   := $(OUT)/target_rs
ATTACKER := $(OUT)/attacker_rs
CONF     := $(OUT)/attacker.conf

# Static musl, baseline x86-64 only (no AVX/IFUNC dispatch).
RFLAGS := --edition 2021 -O --target x86_64-unknown-linux-musl \
          -C target-feature=+crt-static -C strip=symbols

# Offset overrides (hex, relative to _stext). Empty => built-in default in src/target.rs.
OFF_VARS := OFF_ENTRY_PAGE OFF_PIVOT OFF_PIVOT2 OFF_POP_RDI \
            OFF_INIT_CRED OFF_COMMIT_CREDS OFF_POP_RSP
OFF_ENV  := $(foreach v,$(OFF_VARS),$(if $($(v)),$(v)=$($(v)),))

.PHONY: all target attacker check clean

all: $(TARGET) $(ATTACKER) $(CONF)

target: $(TARGET)
attacker: $(ATTACKER)

$(OUT):
	@mkdir -p $(OUT)

$(TARGET): src/target.rs | $(OUT)
	$(OFF_ENV) $(RUSTC) $(RFLAGS) -o $@ $<

$(ATTACKER): src/attacker.rs | $(OUT)
	$(OFF_ENV) $(RUSTC) $(RFLAGS) -o $@ $<

# attacker_rs reads attacker.conf from the directory it lives in.
$(CONF): src/attacker.conf | $(OUT)
	cp $< $@

check: all
	@for b in $(TARGET) $(ATTACKER); do \
	  echo "=== $$b ==="; \
	  (file $$b 2>/dev/null || echo "(file(1) not installed)"); \
	  (ldd $$b 2>&1 | head -2) || true; \
	  stat -c '%s bytes' $$b; \
	  sha256sum $$b; \
	  echo -n "vector instructions beyond baseline (should be 0): "; \
	  (objdump -d $$b | grep -cE '%ymm|%zmm|vzeroupper' || true); \
	done
	@echo "=== EntryBleed instructions in $(TARGET) ==="; \
	  (objdump -d $(TARGET) | grep -oE 'prefetchnta|prefetcht2|rdtscp' | sort -u | tr '\n' ' '); \
	  echo
	@echo "=== $(CONF) ==="; ls -l $(CONF)

clean:
	rm -rf $(OUT)
