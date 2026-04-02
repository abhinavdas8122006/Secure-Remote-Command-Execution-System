#!/usr/bin/env python3
import argparse
import sys

from secure_exec.config import DEFAULT_CONFIG_PATH, load_server_config
from secure_exec.server_core import RemoteExecutionServer


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Secure remote command execution server")
    parser.add_argument(
        "--config",
        default=str(DEFAULT_CONFIG_PATH),
        help="Path to the JSON server configuration file.",
    )
    parser.add_argument("--host", help="Host interface to bind to.")
    parser.add_argument("--port", type=int, help="TCP port to bind to.")
    parser.add_argument(
        "--tls",
        action="store_true",
        help="Enable TLS for encrypted client-server communication.",
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    config = load_server_config(args.config)
    host = args.host or config["host"]
    port = args.port or (config["secure_port"] if args.tls else config["port"])

    server = RemoteExecutionServer(config=config, host=host, port=port, use_tls=args.tls)
    transport = "TLS" if args.tls else "plain TCP"
    print(f"Starting {transport} server on {host}:{port}")
    if args.tls:
        print(f"Certificate: {config['tls']['certfile']}")
        print(f"Private key: {config['tls']['keyfile']}")

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down server.")
        server.stop()
    except Exception as exc:
        print(f"Server failed: {exc}", file=sys.stderr)
        server.stop()
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

