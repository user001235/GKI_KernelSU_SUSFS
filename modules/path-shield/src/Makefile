# Kleaf supplies KERNEL_SRC, M, O, and the toolchain arguments. Standalone
# builds must explicitly supply KDIR for the matching, already-built kernel.
ifneq ($(KERNEL_SRC),)
kernel_dir := $(KERNEL_SRC)
else
kernel_dir := $(KDIR)
M ?= $(CURDIR)
ARCH ?= arm64
LLVM ?= 1
LLVM_IAS ?= 1
standalone_args := ARCH=$(ARCH) LLVM=$(LLVM) LLVM_IAS=$(LLVM_IAS)
endif

SIG_HASH ?= sha1
output_dir := $(if $(O),$(O),$(kernel_dir))

.PHONY: modules modules_install clean sign
modules modules_install clean:
	@test -n "$(kernel_dir)" || { echo "Set KDIR to the built Android GKI kernel directory" >&2; exit 1; }
	$(MAKE) -C "$(kernel_dir)" M="$(M)" $(if $(O),O="$(O)") $(standalone_args) $@

# Use the matching kernel build's key when signing a standalone module.
sign:
	@if [ -n "$(output_dir)" ] && [ -x "$(output_dir)/scripts/sign-file" ] && \
	    [ -f "$(output_dir)/certs/signing_key.pem" ] && [ -f "$(output_dir)/certs/signing_key.x509" ]; then \
		"$(output_dir)/scripts/sign-file" "$(SIG_HASH)" \
			"$(output_dir)/certs/signing_key.pem" "$(output_dir)/certs/signing_key.x509" \
			"$(CURDIR)/path_shield.ko"; \
	else \
		echo "Signing key or sign-file not found in $(output_dir); skipping signature"; \
	fi
