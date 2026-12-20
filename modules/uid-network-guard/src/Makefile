# Kleaf supplies KERNEL_SRC and O. Standalone builds can override KDIR.
KDIR ?= /lib/modules/$(shell uname -r)/build
M ?= $(CURDIR)
kernel_dir := $(if $(KERNEL_SRC),$(KERNEL_SRC),$(KDIR))

.PHONY: all modules modules_install clean
all: modules

modules modules_install clean:
	$(MAKE) -C "$(kernel_dir)" M="$(M)" $(if $(O),O="$(O)") $@

