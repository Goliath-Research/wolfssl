# Build wolfSSL with IDE/VisualDSP/user_settings.h and run the legacy-protocol
# floor tests. Run from anywhere:
#   make -C tests/visualdsp_legacy_tls test
#
# The test exits non-zero while a peer can still negotiate TLS 1.0, TLS 1.1,
# SSL 3.0, static RSA, or triple-DES with the default methods in that settings
# file. It exits zero once those negotiations are refused.

ROOT := $(abspath $(dir $(lastword $(MAKEFILE_LIST)))/../..)
BUILD := $(abspath $(dir $(lastword $(MAKEFILE_LIST))))/build
STUBS := $(abspath $(dir $(lastword $(MAKEFILE_LIST))))/stubs

CC ?= gcc
CFLAGS := -DWOLFSSL_USER_SETTINGS -O1 -Wall -Wno-unused-function \
	-Wno-deprecated-declarations -Wno-unused-variable \
	-Wno-implicit-function-declaration \
	-I$(STUBS) -I$(ROOT)/IDE/VisualDSP -I$(ROOT)

WOLF_SRC := \
	src/ssl.c src/internal.c src/tls.c src/tls13.c src/wolfio.c src/keys.c \
	wolfcrypt/src/aes.c wolfcrypt/src/des3.c wolfcrypt/src/sha.c \
	wolfcrypt/src/sha256.c wolfcrypt/src/sha512.c wolfcrypt/src/sha3.c \
	wolfcrypt/src/md5.c wolfcrypt/src/hmac.c wolfcrypt/src/cmac.c \
	wolfcrypt/src/rsa.c wolfcrypt/src/ecc.c wolfcrypt/src/dh.c \
	wolfcrypt/src/dsa.c wolfcrypt/src/asn.c wolfcrypt/src/coding.c \
	wolfcrypt/src/random.c wolfcrypt/src/hash.c wolfcrypt/src/tfm.c \
	wolfcrypt/src/wolfmath.c wolfcrypt/src/wc_port.c \
	wolfcrypt/src/logging.c wolfcrypt/src/error.c wolfcrypt/src/pwdbased.c \
	wolfcrypt/src/memory.c wolfcrypt/src/kdf.c wolfcrypt/src/cpuid.c \
	wolfcrypt/src/wc_encrypt.c wolfcrypt/src/pkcs12.c

WOLF_OBJ := $(patsubst %.c,$(BUILD)/%.o,$(WOLF_SRC))
PORT_OBJ := $(BUILD)/port.o
TEST_OBJ := $(BUILD)/legacy_floor_test.o
TEST_BIN := $(BUILD)/legacy_floor_test

.PHONY: all test clean

all: $(TEST_BIN)

test: $(TEST_BIN)
	cd $(ROOT) && $(TEST_BIN)

$(TEST_BIN): $(WOLF_OBJ) $(PORT_OBJ) $(TEST_OBJ)
	$(CC) -o $@ $(WOLF_OBJ) $(PORT_OBJ) $(TEST_OBJ) -lm

$(BUILD)/port.o: port.c
	@mkdir -p $(dir $@)
	$(CC) -O1 -Wall -c -o $@ $<

$(BUILD)/legacy_floor_test.o: legacy_floor_test.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -c -o $@ $<

$(BUILD)/%.o: $(ROOT)/%.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -c -o $@ $<

clean:
	rm -rf $(BUILD)
