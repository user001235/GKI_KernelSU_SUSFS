# Kleaf supplies KERNEL_SRC, M, O and its selected toolchain. Never use the
# build host's /lib/modules headers or override the kernel's signing policy.
M ?= $(CURDIR)
ifneq ($(KERNEL_SRC),)
kernel_dir := $(KERNEL_SRC)
else
kernel_dir := $(KDIR)
ARCH ?= arm64
LLVM ?= 1
LLVM_IAS ?= 1
standalone_args := ARCH=$(ARCH) LLVM=$(LLVM) LLVM_IAS=$(LLVM_IAS)
endif

.PHONY: all modules modules_install clean
all: modules

modules modules_install clean:
	@test -n "$(kernel_dir)" || { echo "Set KDIR to the matching Android GKI kernel build" >&2; exit 1; }
	@test -n "$(M)" || { echo "Missing external module directory (M)" >&2; exit 1; }
	$(MAKE) -C "$(kernel_dir)" M="$(M)" $(if $(O),O="$(O)") $(standalone_args) $@
