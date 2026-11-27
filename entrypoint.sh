#!/bin/sh
UUID="${UUID:-00000000-0000-0000-0000-000000000000}"
cat > /tmp/config.json <<EOF
{"log":{"level":"warn"},"inbounds":[{"type":"vless","tag":"in","listen":"0.0.0.0","listen_port":PORTNUM,"users":[{"uuid":"${UUID}"}],"transport":{"type":"ws","path":"/ray"}}],"outbounds":[{"type":"direct","tag":"out"}]}
EOF
sed -i "s/PORTNUM/${PORT:-8080}/" /tmp/config.json
exec sing-box run -c /tmp/config.json







