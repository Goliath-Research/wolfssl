# Build wolfCrypt the way IDE/VisualDSP/user_settings.h configures it and run
# the PEM length tests. From the wolfSSL repository root:
#
#   make -C tests/visualdsp_pem_oob
#   ./tests/visualdsp_pem_oob/test_visualdsp_pem_bound
#
# The tests exit non-zero while XSTRNSTR ignores its length argument.

HERE      := $(abspath $(dir $(lastword $(MAKEFILE_LIST))))
REPO_ROOT := $(abspath $(HERE)/../..)
PLATFORM  := $(HERE)/platform
BUILD     := $(HERE)/build

# cc on this image is clang without the ASan runtime. gcc provides it.
CC      ?= gcc
CFLAGS  := -O1 -g -ffunction-sections -fdata-sections -fno-omit-frame-pointer \
           -fsanitize=address -D_GNU_SOURCE -DWOLFSSL_USER_SETTINGS \
           -I$(PLATFORM) -I$(REPO_ROOT)/IDE/VisualDSP -I$(REPO_ROOT) \
           -Wno-unused-function -Wno-unused-variable -Wno-cpp \
           -Wno-macro-redefined
LDFLAGS := -Wl,--gc-sections -fsanitize=address -lm

# Only the objects the PEM parser references are required. --gc-sections drops
# the rest of each translation unit. Add a file here if the link reports it.
WOLF_SRCS := \
    wolfcrypt/src/asn.c \
    wolfcrypt/src/coding.c \
    wolfcrypt/src/wc_port.c \
    wolfcrypt/src/memory.c \
    wolfcrypt/src/logging.c \
    wolfcrypt/src/error.c \
    wolfcrypt/src/wc_encrypt.c \
    wolfcrypt/src/tfm.c \
    wolfcrypt/src/ecc.c \
    wolfcrypt/src/aes.c \
    wolfcrypt/src/des3.c \
    wolfcrypt/src/sha.c \
    wolfcrypt/src/sha256.c \
    wolfcrypt/src/sha512.c \
    wolfcrypt/src/sha3.c \
    wolfcrypt/src/chacha.c \
    wolfcrypt/src/poly1305.c \
    wolfcrypt/src/md5.c \
    wolfcrypt/src/hmac.c \
    wolfcrypt/src/hash.c \
    wolfcrypt/src/pwdbased.c \
    wolfcrypt/src/random.c \
    wolfcrypt/src/rsa.c \
    wolfcrypt/src/dh.c \
    wolfcrypt/src/wolfmath.c \
    wolfcrypt/src/integer.c

TEST_SRC := $(HERE)/test_visualdsp_pem_bound.c
STUB_SRC := $(HERE)/fcl_stubs.c
BIN      := $(HERE)/test_visualdsp_pem_bound

WOLF_OBJS := $(patsubst %.c,$(BUILD)/%.o,$(WOLF_SRCS))
TEST_OBJ  := $(BUILD)/test_visualdsp_pem_bound.o
STUB_OBJ  := $(BUILD)/fcl_stubs.o

.PHONY: all clean run

all: $(BIN)

$(BIN): $(WOLF_OBJS) $(TEST_OBJ) $(STUB_OBJ)
	$(CC) -o $@ $^ $(LDFLAGS)

$(BUILD)/%.o: $(REPO_ROOT)/%.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -c -o $@ $<

$(TEST_OBJ): $(TEST_SRC)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -c -o $@ $<

$(STUB_OBJ): $(STUB_SRC)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -I$(PLATFORM) -c -o $@ $<

run: $(BIN)
	$(BIN)

clean:
	rm -rf $(BUILD) $(BIN)
