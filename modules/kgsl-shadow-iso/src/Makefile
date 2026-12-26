# Kleaf passes KERNEL_SRC, M, O, and its configured toolchain arguments.
# Standalone builds use KDIR and the local toolchain defaults.

ifneq ($(KERNEL_SRC),)
kernel_dir := $(KERNEL_SRC)
else
KDIR ?= $(CURDIR)/../kernel_out
kernel_dir := $(KDIR)
M ?= $(CURDIR)
ARCH ?= arm64
LLVM ?= 1
LLVM_IAS ?= 1
CROSS_COMPILE ?= aarch64-linux-gnu-

standalone_args := ARCH=$(ARCH) LLVM=$(LLVM) LLVM_IAS=$(LLVM_IAS) \
                   CROSS_COMPILE=$(CROSS_COMPILE) \
                   CONFIG_MODULE_SIG=n CONFIG_MODULE_SIG_ALL=n
endif

.PHONY: all modules modules_install clean

all: modules

modules modules_install clean:
	$(MAKE) -C "$(kernel_dir)" M="$(M)" $(if $(O),O="$(O)") $(standalone_args) $@
