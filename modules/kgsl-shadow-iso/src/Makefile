# Out-of-tree GKI 6.6 (android15-6.6, aarch64) LKM Makefile
# Matches Android Clang 18.0.0 (r510928) + LLD 18.0.0, CONFIG_CFI_CLANG=y, CONFIG_MODVERSIONS=y
# Module signing is intentionally disabled for CONFIG_MODULE_SIG_PROTECT=y compatibility.

KDIR ?= $(CURDIR)/../kernel_out
ARCH ?= arm64
LLVM ?= 1
LLVM_IAS ?= 1
CROSS_COMPILE ?= aarch64-linux-gnu-

MAKE_ARGS := ARCH=$(ARCH) LLVM=$(LLVM) LLVM_IAS=$(LLVM_IAS) \
             CROSS_COMPILE=$(CROSS_COMPILE) \
             CONFIG_MODULE_SIG=n CONFIG_MODULE_SIG_ALL=n

.PHONY: all clean

all:
	$(MAKE) -C $(KDIR) M=$(CURDIR) $(MAKE_ARGS) modules

clean:
	$(MAKE) -C $(KDIR) M=$(CURDIR) $(MAKE_ARGS) clean
