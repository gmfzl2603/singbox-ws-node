#!/bin/sh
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
cat > /tmp/config.json <<EOF
{"log":{"level":"warn"},"inbounds":[{"type":"vless","tag":"in","listen":"0.0.0.0","listen_port":PORTNUM,"users":[${USERS}],"transport":{"type":"ws","path":"/ray"}}],"outbounds":[{"type":"direct","tag":"out"}]}
EOF
sed -i "s/PORTNUM/${PORT:-8080}/" /tmp/config.json
exec sing-box run -c /tmp/config.json
