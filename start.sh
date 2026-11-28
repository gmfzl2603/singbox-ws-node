#!/bin/bash
set -e
cd "$(dirname "$0")"

ARCH="$(uname -m)"
case "$ARCH" in
  x86_64)
    ARCH="amd64"
    ;;
  aarch64)
    ARCH="arm64"
    ;;
  *)
    echo "Unsupported architecture: $ARCH" >&2
    exit 1
    ;;
esac

if [ ! -f ./sing-box ]; then
  curl -fsSL -o "sing-box-1.11.15-linux-${ARCH}.tar.gz" "https://github.com/SagerNet/sing-box/releases/download/v1.11.15/sing-box-1.11.15-linux-${ARCH}.tar.gz"
  tar -xzf "sing-box-1.11.15-linux-${ARCH}.tar.gz" --strip-components=1
  rm -f "sing-box-1.11.15-linux-${ARCH}.tar.gz"
  chmod +x sing-box
fi

UUID="${UUID:-00000000-0000-0000-0000-000000000000}"
PORT="${PORT:-8080}"

UUIDS_RAW="${UUIDS:-$UUID}"
USERS_JSON=""
IFS=',' read -ra ARR <<< "$UUIDS_RAW"
for u in "${ARR[@]}"; do
  u="$(echo "$u" | tr -d '[:space:]')"
  [ -z "$u" ] && continue
  [ -n "$USERS_JSON" ] && USERS_JSON="${USERS_JSON},"
  USERS_JSON="${USERS_JSON}{\"uuid\": \"${u}\"}"
done
[ -z "$USERS_JSON" ] && USERS_JSON="{\"uuid\": \"${UUID}\"}"

cat > config.json <<EOF
{
  "log": {
    "level": "info"
  },
  "inbounds": [
    {
      "type": "vless",
      "listen": "0.0.0.0",
      "listen_port": $PORT,
      "users": [
        ${USERS_JSON}
      ],
      "transport": {
        "type": "ws",
        "path": "/ray"
      }
    }
  ],
  "outbounds": [
    {
      "type": "direct"
    }
  ]
}
EOF

exec ./sing-box run -c config.json
