KDIR := $(KDIR)
MDIR := $(realpath $(dir $(abspath $(lastword $(MAKEFILE_LIST)))))
ODIR ?= $(MDIR)
KERNEL_RELEASE := $(shell cat $(KDIR)/include/config/kernel.release 2>/dev/null)
KERNEL_HAS_MO := $(shell echo "$(KERNEL_RELEASE)" | \
	awk -F. '{print ($$1 > 6 || ($$1 == 6 && $$2 >= 13))}')

# Linux 6.13 added MO= for a separate module output directory.
ifeq ($(KERNEL_HAS_MO),1)
KBUILD_ARGS := M=$(MDIR) MO=$(ODIR)
else
KBUILD_ARGS := M=$(ODIR) src=$(MDIR)
endif

$(info -- KDIR: $(KDIR))
$(info -- MDIR: $(MDIR))
$(info -- ODIR: $(ODIR))
$(info -- KERNEL RELEASE: $(KERNEL_RELEASE))
$(info -- KBUILD_ARGS: $(KBUILD_ARGS))

.PHONY: all clean check_symbol

all: check_symbol
	$(MAKE) -C $(KDIR) $(KBUILD_ARGS) modules -j$(shell nproc)
	./check_symbol $(ODIR)/antirpe_ace_u.ko $(KDIR)/vmlinux

check_symbol: tools/check_symbol.c
	$(CC) -O2 -Wall tools/check_symbol.c -o check_symbol

clean:
	$(MAKE) -C $(KDIR) $(KBUILD_ARGS) clean
	rm -f check_symbol
