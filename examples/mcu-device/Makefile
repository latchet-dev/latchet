# Build and test the MCU device client on Linux.
# Usage: ./fetch-mbedtls.sh DIR && make MBEDTLS_DIR=DIR/mbedtls-3.6.8 [device|test|test-sanitize|measure|size]
ifndef MBEDTLS_DIR
$(error set MBEDTLS_DIR to an unpacked mbedTLS 3.6 release, see fetch-mbedtls.sh)
endif

BUILD ?= build
OPT ?= -Os
CFLAGS += $(OPT) -g -std=c99 -ffunction-sections -fdata-sections -D_DEFAULT_SOURCE $(SANITIZE)
WARNINGS = -Wall -Wextra -Werror
INCLUDES = -isystem $(MBEDTLS_DIR)/include -I.
CONFIG = -DMBEDTLS_CONFIG_FILE='"mcu_mbedtls_config.h"'
TEST_CONFIG = -DMBEDTLS_CONFIG_FILE='"tests/mbedtls_test_config.h"'
LDFLAGS += -Wl,--gc-sections $(SANITIZE)

SOURCES = $(wildcard $(MBEDTLS_DIR)/library/*.c)
OBJECTS = $(patsubst $(MBEDTLS_DIR)/library/%.c,%.o,$(SOURCES))

.PHONY: all device test test-sanitize measure size clean
all: device
device: $(BUILD)/device

# mbedTLS twice: as a device builds it, and with the server side the tests need.
$(BUILD)/mbedtls/%.o: $(MBEDTLS_DIR)/library/%.c mcu_mbedtls_config.h
	@mkdir -p $(@D)
	$(CC) $(CFLAGS) $(CONFIG) $(INCLUDES) -c $< -o $@
$(BUILD)/mbedtls-test/%.o: $(MBEDTLS_DIR)/library/%.c mcu_mbedtls_config.h tests/mbedtls_test_config.h
	@mkdir -p $(@D)
	$(CC) $(CFLAGS) $(TEST_CONFIG) $(INCLUDES) -c $< -o $@
$(BUILD)/libmbedtls.a: $(addprefix $(BUILD)/mbedtls/,$(OBJECTS))
	$(AR) rcs $@ $^
$(BUILD)/libmbedtls-test.a: $(addprefix $(BUILD)/mbedtls-test/,$(OBJECTS))
	$(AR) rcs $@ $^

$(BUILD)/latchet_mcu.o: latchet_mcu.c latchet_mcu.h mcu_mbedtls_config.h
	@mkdir -p $(@D)
	$(CC) $(CFLAGS) $(WARNINGS) $(CONFIG) $(INCLUDES) -c $< -o $@
$(BUILD)/device: main_posix.c $(BUILD)/latchet_mcu.o $(BUILD)/libmbedtls.a
	$(CC) $(CFLAGS) $(WARNINGS) $(CONFIG) $(INCLUDES) $^ $(LDFLAGS) -o $@
$(BUILD)/unit: tests/unit.c latchet_mcu.c latchet_mcu.h $(BUILD)/libmbedtls-test.a
	$(CC) $(CFLAGS) $(WARNINGS) $(TEST_CONFIG) $(INCLUDES) tests/unit.c latchet_mcu.c \
		$(BUILD)/libmbedtls-test.a $(LDFLAGS) -o $@
$(BUILD)/measure: tests/measure.c $(BUILD)/latchet_mcu.o $(BUILD)/libmbedtls.a
	$(CC) $(CFLAGS) $(WARNINGS) $(CONFIG) $(INCLUDES) $^ $(LDFLAGS) -pthread -o $@

test: $(BUILD)/device $(BUILD)/unit
	$(BUILD)/unit
	python3 -I tests/e2e.py $(BUILD)/device

# The sanitizers cover mbedTLS too, in a build directory of their own.
test-sanitize:
	$(MAKE) test BUILD=$(BUILD)/sanitize OPT=-Og \
		SANITIZE='-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer'

measure: $(BUILD)/measure $(BUILD)/device
	python3 -I tests/e2e.py $(BUILD)/device --measure $(BUILD)/measure

# Code and constants one device image pulls in, without the C library.
size: $(BUILD)/latchet_mcu.o $(BUILD)/libmbedtls.a
	$(LD) -r --gc-sections -e latchet_mcu_claim \
		-u latchet_mcu_key_create -u latchet_mcu_device_init -u latchet_mcu_dial \
		-u latchet_mcu_accept -u latchet_mcu_accept_wait -u latchet_mcu_read \
		-u latchet_mcu_write -u latchet_mcu_shutdown -u latchet_mcu_close \
		$^ -o $(BUILD)/linked.o
	size $(BUILD)/linked.o
	size $(BUILD)/latchet_mcu.o

clean:
	rm -rf $(BUILD)
