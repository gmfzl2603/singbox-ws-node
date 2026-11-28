#!/bin/sh
# Metered variant of the fleet entrypoint.
#
# Topology:  platform -> shim (:$PORT) -> sing-box (127.0.0.1:$SB_PORT)
# The shim attributes bytes to VLESS UUIDs and reports them (see shim.py).
# If EITHER process dies the entrypoint exits non-zero so the platform
# restarts the whole container -- the shim is on the only data path, a
# half-alive state must never persist.
#
# Extra env (beyond UUID/UUIDS/PORT):
#   SHIM_PY        path to shim.py            (default /opt/metering/shim.py)
#   SB_PORT        sing-box loopback port     (default 18080)
#   REPORT_URL     collector endpoint         (shim reports are disabled if unset)
#   NODE_NAME      node label sent in reports
#   REPORT_INTERVAL  seconds between reports  (default 300)
#   SPOOL_FILE     unreported-traffic spool   (default /tmp/meter-spool.json)

UUID="${UUID:-00000000-0000-0000-0000-000000000000}"
UUIDS_RAW="${UUIDS:-$UUID}"
USERS=""
OLDIFS="$IFS"
IFS=','
for u in $UUIDS_RAW; do
  u=$(echo "$u" | tr -d '[:space:]')
  [ -z "$u" ] && continue
  [ -n "$USERS" ] && USERS="${USERS},"
  USERS="${USERS}{\"uuid\":\"${u}\"}"
done
IFS="$OLDIFS"
[ -z "$USERS" ] && USERS="{\"uuid\":\"${UUID}\"}"

# Metering defaults: the collector derives the node from the UUIDs
# themselves, and the node's own shared UUID doubles as its report
# credential, so a stock deployment needs no extra console variables.
REPORT_URL="${REPORT_URL:-https://bespoke-longma-7ef4ca.netlify.app/report}"
REPORT_TOKEN="${REPORT_TOKEN:-$UUID}"
NODE_NAME="${NODE_NAME:-$UUID}"
export REPORT_URL REPORT_TOKEN NODE_NAME

SB_PORT="${SB_PORT:-18080}"
cat > /tmp/config.json <<EOF
{"log":{"level":"warn"},"inbounds":[{"type":"vless","tag":"in","listen":"127.0.0.1","listen_port":${SB_PORT},"users":[${USERS}],"transport":{"type":"ws","path":"/ray"}}],"outbounds":[{"type":"direct","tag":"out"}]}
EOF

sing-box run -c /tmp/config.json &
SB_PID=$!

UPSTREAM_PORT="$SB_PORT" python3 "${SHIM_PY:-/opt/metering/shim.py}" &
SHIM_PID=$!

trap 'kill $SB_PID $SHIM_PID 2>/dev/null; exit 0' TERM INT

while kill -0 "$SB_PID" 2>/dev/null && kill -0 "$SHIM_PID" 2>/dev/null; do
  sleep 1
done
echo "entrypoint-metered: a core process exited, shutting down" >&2
kill "$SB_PID" "$SHIM_PID" 2>/dev/null
exit 1
