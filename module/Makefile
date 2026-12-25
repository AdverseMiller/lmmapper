ifneq ($(KERNELRELEASE),)
ccflags-y += -I$(src)/include
obj-m += hello.o
hello-y := src/hello.o
obj-m += stress.o
stress-y := src/stress.o
obj-m += stress_big.o
stress_big-y := src/stress_big.o
else
KDIR ?= /lib/modules/$(shell uname -r)/build

# The release to claim in each module's vermagic. The mapper never reads it,
# but the kernel's loader does, so setting it to the release under test lets
# the same object be offered to the loader as well as mapped by hand. Leave
# it empty to keep whatever the build tree reports.
TARGET_RELEASE ?= 7.3.4

MODULES := hello.ko stress.ko stress_big.ko

.PHONY: all module clean retarget

all: module

module:
	$(MAKE) -C $(KDIR) M=$(CURDIR) modules
ifneq ($(TARGET_RELEASE),)
	@for module in $(MODULES); do \
		python3 ../tools/retarget_vermagic.py $$module $(TARGET_RELEASE) || exit 1; \
	done
endif

clean:
	$(MAKE) -C $(KDIR) M=$(CURDIR) clean
endif