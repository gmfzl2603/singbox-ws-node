# singbox-ws-node

An open-source, one-click deployable sing-box VLESS+WebSocket private node template for PaaS platforms.

This repository provides a minimal, Dockerfile-based node: the container builds from the sing-box image, generates its configuration at startup, and listens on `$PORT`. Set your own `UUID` via an environment variable; the WebSocket path is `/ray`.

## Deploy

1. Build the Dockerfile on any container PaaS.
2. Set the `PORT` and `UUID` environment variables.
3. Deploy the container and connect to your node using the `UUID` you set.

## License

This project is licensed under the MIT License. See [LICENSE](LICENSE) for details.

## Sponsors

Sponsors and infrastructure partners are credited here.



