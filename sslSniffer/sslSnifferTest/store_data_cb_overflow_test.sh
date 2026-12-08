#!/usr/bin/env bash
# Fails while the snifftest store-data callback keeps one buffer sized to the
# first TLS application-data record. Passes once that buffer holds every record
# in the packet and the plaintext scan stays inside it.
#
# Requires: gcc, python3, tcpdump, sudo (for capture on lo), and a wolfSSL
# tree that can be configured. Build flags, if a suitable snifftest is not
# already present:
#   ./autogen.sh
#   ./configure --enable-sniffer --disable-shared \
#       CPPFLAGS=-DWOLFSSL_SNIFFER_STORE_DATA_CB \
#       CFLAGS='-fsanitize=address -fno-omit-frame-pointer -g -O1' \
#       LDFLAGS=-fsanitize=address
#   make -j examples/server/server examples/client/client \
#       sslSniffer/sslSnifferTest/snifftest
#
# Run from anywhere:
#   sslSniffer/sslSnifferTest/store_data_cb_overflow_test.sh
#
# WOLFSSL_SNIFFER_CHAIN_INPUT calls the same myStoreDataCb and DecodePacket
# loop and is not built as a second binary here.

set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
cd "$ROOT"

export ASAN_OPTIONS="${ASAN_OPTIONS:-halt_on_error=1:detect_leaks=0:abort_on_error=1}"

SNIFF=./sslSniffer/sslSnifferTest/snifftest
SERVER=./examples/server/server
CLIENT=/tmp/store_data_cb_two_record_client
KEY=./certs/statickeys/ecc-secp256r1.pem
MERGE=./sslSniffer/sslSnifferTest/merge_tls_records.py

need_build=0
if [[ ! -x "$SNIFF" || ! -x "$SERVER" ]]; then
    need_build=1
else
    # snifftest -? exits non-zero after printing the feature list.
    features=$("$SNIFF" -? 2>&1 || true)
    if ! grep -q 'store_data_cb ' <<<"$features"; then
        need_build=1
    fi
    # grep -q can SIGPIPE the producer; do not use pipefail for this check.
    set +o pipefail
    if ! nm -a "$SNIFF" 2>/dev/null | grep -q '__asan_'; then
        need_build=1
    fi
    set -o pipefail
fi

if [[ "$need_build" -eq 1 ]]; then
    if [[ ! -f ./configure ]]; then
        ./autogen.sh
    fi
    ./configure --enable-sniffer --disable-shared \
        CPPFLAGS=-DWOLFSSL_SNIFFER_STORE_DATA_CB \
        CFLAGS="-fsanitize=address -fno-omit-frame-pointer -g -O1" \
        LDFLAGS=-fsanitize=address
    make -j"$(nproc)" examples/server/server sslSniffer/sslSnifferTest/snifftest
fi

gcc -fsanitize=address -fno-omit-frame-pointer -O1 -g -I"$ROOT" \
    -o "$CLIENT" \
    "$ROOT/sslSniffer/sslSnifferTest/store_data_cb_two_record_client.c" \
    "$ROOT/src/.libs/libwolfssl.a" -lpthread -lm

MSG_A="AAAAAAAAAA"
MSG_B="BBBBBBBBBB"
MSG_C=$(python3 -c 'print("C"*2000)')
# TLS 1.3 record on the wire: 5 byte header + plaintext + 1 byte type + 16 byte tag.
wire_len() { echo $(( $1 + 22 )); }

PORT=${PORT:-11131}
WORKDIR=$(mktemp -d /tmp/store-data-cb.XXXXXX)
cleanup() {
    if [[ -n "${TCPDUMP_PID:-}" ]]; then sudo kill "$TCPDUMP_PID" 2>/dev/null || true; fi
    if [[ -n "${SERVER_PID:-}" ]]; then kill "$SERVER_PID" 2>/dev/null || true; fi
    rm -rf "$WORKDIR"
}
trap cleanup EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }

capture() {
    local name=$1 msg2=$2
    sudo rm -f "$WORKDIR/${name}.pcap"
    sudo tcpdump -i lo -n -s 0 -U -w "$WORKDIR/${name}.pcap" "tcp port $PORT" \
        >"$WORKDIR/tcpdump.log" 2>&1 &
    TCPDUMP_PID=$!
    sleep 0.3
    "$SERVER" -i -e -d -v 4 -p "$PORT" -b --force-curve SECP256R1 \
        >"$WORKDIR/${name}.server" 2>&1 &
    SERVER_PID=$!
    sleep 0.3
    "$CLIENT" 127.0.0.1 "$PORT" "$MSG_A" "$msg2" >"$WORKDIR/${name}.client" 2>&1
    sleep 0.8
    sudo kill "$TCPDUMP_PID" || true
    wait "$TCPDUMP_PID" 2>/dev/null || true
    TCPDUMP_PID=
    kill "$SERVER_PID" || true
    wait "$SERVER_PID" 2>/dev/null || true
    SERVER_PID=
    sudo chown "$(id -u):$(id -g)" "$WORKDIR/${name}.pcap"
    grep -q "wrote" "$WORKDIR/${name}.client" || {
        cat "$WORKDIR/${name}.client" "$WORKDIR/${name}.server" >&2
        fail "$name client did not send both records"
    }
}

run_sniff() {
    local pcap=$1 out=$2
    set +e
    "$SNIFF" -pcap "$pcap" -key "$KEY" -server 127.0.0.1 -port "$PORT" \
        >"$out" 2>&1
    local rc=$?
    set -e
    echo "$rc"
}

line_has_both() {
    local out=$1 a=$2 b=$3
    awk -v a="$a" -v b="$b" '
        index($0, "SSL App Data") && index($0, a) && index($0, b) { found=1 }
        END { exit !found }
    ' "$out"
}

echo "capture separate records"
capture separate "$MSG_B"
sep_rc=$(run_sniff "$WORKDIR/separate.pcap" "$WORKDIR/separate.out")
echo "separate snifftest exit $sep_rc"
if [[ "$sep_rc" -ne 0 ]]; then
    cat "$WORKDIR/separate.out" >&2
    fail "separate records should decrypt without overflowing"
fi
grep -q "$MSG_A" "$WORKDIR/separate.out" || fail "missing first plaintext"
grep -q "$MSG_B" "$WORKDIR/separate.out" || fail "missing second plaintext"
if line_has_both "$WORKDIR/separate.out" "$MSG_A" "$MSG_B"; then
    fail "records were already in one packet; capture did not separate them"
fi

echo "two equal records in one segment"
python3 "$MERGE" "$WORKDIR/separate.pcap" "$WORKDIR/equal.pcap" "$PORT" \
    "$(wire_len ${#MSG_A})" "$(wire_len ${#MSG_B})"
eq_rc=$(run_sniff "$WORKDIR/equal.pcap" "$WORKDIR/equal.out")
echo "equal snifftest exit $eq_rc"
if [[ "$eq_rc" -ne 0 ]]; then
    cat "$WORKDIR/equal.out" >&2
    fail "equal records overflowed or failed to decrypt (exit $eq_rc)"
fi
if ! line_has_both "$WORKDIR/equal.out" "$MSG_A" "$MSG_B"; then
    cat "$WORKDIR/equal.out" >&2
    fail "combined packet did not yield both plaintexts in one buffer"
fi
if grep -q 'heap-buffer-overflow' "$WORKDIR/equal.out"; then
    fail "equal records still report a heap overflow"
fi

echo "capture larger second record"
capture large "$MSG_C"
python3 "$MERGE" "$WORKDIR/large.pcap" "$WORKDIR/large-one.pcap" "$PORT" \
    "$(wire_len ${#MSG_A})" "$(wire_len ${#MSG_C})"
lg_rc=$(run_sniff "$WORKDIR/large-one.pcap" "$WORKDIR/large.out")
echo "large snifftest exit $lg_rc"
if [[ "$lg_rc" -ne 0 ]]; then
    cat "$WORKDIR/large.out" >&2
    fail "larger second record overflowed or failed to decrypt (exit $lg_rc)"
fi
if ! line_has_both "$WORKDIR/large.out" "$MSG_A" "CCCCCCCCCC"; then
    cat "$WORKDIR/large.out" >&2
    fail "combined packet did not yield both the short and the long plaintext"
fi
if grep -q 'heap-buffer-overflow' "$WORKDIR/large.out"; then
    fail "larger second record still reports a heap overflow"
fi

echo "PASS"
