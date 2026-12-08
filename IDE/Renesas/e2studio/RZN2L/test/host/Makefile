# Host build of the RZ/N2L sample server reply test.
# WOLFSSL_BUILD is a CMake build directory that contains wolfssl/options.h
# and libwolfssl.so. WOLFSSL_SRC is the wolfSSL source root.
WOLFSSL_BUILD ?= /tmp/wolf-build
WOLFSSL_SRC   ?= $(abspath ../../../../../..)
REPO_ROOT     ?= $(WOLFSSL_SRC)

CC      ?= gcc
CFLAGS  ?= -O2 -g -Wall -Wno-int-conversion -pthread
CPPFLAGS = -DTLS_SERVER -DWOLFSSL_USE_OPTIONS_H \
           -I$(abspath .) \
           -I$(abspath ../..) \
           -I$(abspath ../../common) \
           -I$(WOLFSSL_BUILD) \
           -I$(WOLFSSL_SRC)
LDFLAGS  = -pthread -Wl,--wrap=strlen -Wl,-rpath,$(WOLFSSL_BUILD) \
           -L$(WOLFSSL_BUILD) -lwolfssl

OUT = /tmp/rzn2l-reply-bounds

.PHONY: test clean

test: $(OUT)
	$(OUT) $(REPO_ROOT)

$(OUT): test_reply_bounds.c freertos_stub.c \
        ../src/test/wolf_server.c FreeRTOS_IP.h FreeRTOS_Sockets.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -o $(OUT) \
	    test_reply_bounds.c freertos_stub.c ../src/test/wolf_server.c $(LDFLAGS)

clean:
	rm -f $(OUT)
