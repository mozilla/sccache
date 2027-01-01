#!/bin/bash
set -euo pipefail

SCCACHE="${SCCACHE_PATH:-/sccache/target/debug/sccache}"

# The image has no redis-cli.
redis() { # host port command...
    python3 -c '
import socket, sys
with socket.create_connection((sys.argv[1], int(sys.argv[2])), 5) as s:
    s.sendall((" ".join(sys.argv[3:]) + "\r\n").encode())
    print(s.recv(4096).decode().replace("\r", ""))' "$@"
}

# `get-master-addr-by-name` already names the new master before the sentinel announces the switch.
master() { redis redis-sentinel 26379 SENTINEL master mymaster | grep -xA2 ip | tail -1; }
entries() { redis "$1" 6379 DBSIZE | tr -d ':\n'; }
hits() {
    "$SCCACHE" --show-stats --stats-format=json |
        python3 -c "import sys, json; print(sum(json.load(sys.stdin)['stats']['cache_hits']['counts'].values()))"
}

/sccache/tests/integration/scripts/test-backend.sh

echo "=========================================="
echo "Testing: failover"
echo "=========================================="

OLD_MASTER=$(master)
redis redis-sentinel 26379 SENTINEL failover mymaster
for _ in $(seq 60); do
    NEW_MASTER=$(master)
    [ "$NEW_MASTER" != "$OLD_MASTER" ] && break
    sleep 0.5
done
if [ "$NEW_MASTER" = "$OLD_MASTER" ]; then
    echo "FAIL: the sentinel still names $OLD_MASTER after 30 s"
    exit 1
fi

# The announcement needs a moment to arrive. The old master answers as master for at least 8 s more,
# and what is stored there is lost.
sleep 1
echo "New entry right after the failover from $OLD_MASTER to $NEW_MASTER"
BEFORE=$(entries "$NEW_MASTER")
echo 'int after_failover(void) { return 1; }' > /build/failover.c
"$SCCACHE" gcc -c /build/failover.c -o /build/failover.o
for _ in $(seq 20); do
    AFTER=$(entries "$NEW_MASTER")
    [ "$AFTER" -gt "$BEFORE" ] && break
    sleep 0.5
done
if [ "$AFTER" -le "$BEFORE" ]; then
    echo "FAIL: the new entry is not on the new master"
    exit 1
fi

HITS=$(hits)
"$SCCACHE" gcc -c /build/failover.c -o /build/failover.o
if [ "$(hits)" -le "$HITS" ]; then
    echo "FAIL: the new entry is not a cache hit"
    exit 1
fi

echo "PASS: $TEST_NAME failover"
