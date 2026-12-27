KDIR ?= /lib/modules/$(shell uname -r)/build
PWD  := $(shell pwd)

# Out-of-tree builds default to building as a loadable module (m)
export CONFIG_HMA_PRIO_SHIELD := m

# Disable module signing for unsigned GKI 6.6.x reusable .ko builds
KBUILD_EXTRA_ARGS := CONFIG_HMA_PRIO_SHIELD=m CONFIG_MODULE_SIG=n CONFIG_MODULE_SIG_ALL=n

all:
	$(MAKE) -C $(KDIR) M=$(PWD) $(KBUILD_EXTRA_ARGS) modules
	@if command -v llvm-objcopy >/dev/null 2>&1; then \
		llvm-objcopy --remove-section=.module_sig hma_prio_shield.ko 2>/dev/null || true; \
		llvm-strip --strip-debug hma_prio_shield.ko 2>/dev/null || true; \
	fi

clean:
	$(MAKE) -C $(KDIR) M=$(PWD) clean
