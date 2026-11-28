FROM ghcr.io/sagernet/sing-box:latest
RUN apk add --no-cache python3
COPY entrypoint.sh /entrypoint.sh
COPY shim.py /opt/metering/shim.py
RUN chmod +x /entrypoint.sh
ENTRYPOINT ["/entrypoint.sh"]
