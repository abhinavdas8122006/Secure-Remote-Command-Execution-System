#!/usr/bin/env python3
import argparse
import getpass
import sys

from secure_exec.client_core import RemoteExecutionClient
from secure_exec.config import DEFAULT_CONFIG_PATH, load_server_config


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Secure remote command execution client")
    parser.add_argument(
        "--config",
        default=str(DEFAULT_CONFIG_PATH),
        help="Path to the JSON server configuration file.",
    )
    parser.add_argument("--host", help="Server host to connect to.")
    parser.add_argument("--port", type=int, help="Server port to connect to.")
    parser.add_argument("--username", required=True, help="Username for authentication.")
    parser.add_argument("--password", help="Password for authentication.")
    parser.add_argument("--command", help="Run a single command and exit.")
    parser.add_argument(
        "--tls",
        action="store_true",
        help="Use TLS when connecting to the server.",
    )
    parser.add_argument(
        "--verify-server",
        action="store_true",
        help="Verify the server certificate when using TLS.",
    )
    parser.add_argument("--cafile", help="CA or server certificate file for TLS verification.")
    parser.add_argument(
        "--timeout",
        type=float,
        default=5.0,
        help="Connection timeout in seconds.",
    )
    return parser.parse_args()


def print_command_result(result: dict) -> None:
    print(
        f"[{result['status']}] returncode={result['returncode']} "
        f"server_ms={result['duration_ms']} rtt_ms={result['rtt_ms']}"
    )
    print(result["output"])


def interactive_loop(client: RemoteExecutionClient) -> None:
    print("Authenticated. Enter a whitelisted command, `ping`, or `logout`.")
    while True:
        try:
            command = input("cn-remote> ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            break

        if not command:
            continue
        lowered = command.lower()
        if lowered in {"logout", "exit", "quit"}:
            break
        if lowered == "ping":
            print(f"RTT: {client.ping()} ms")
            continue

        result = client.execute(command)
        print_command_result(result)


def main() -> int:
    args = parse_args()
    config = load_server_config(args.config)
    host = args.host or config["host"]
    port = args.port or (config["secure_port"] if args.tls else config["port"])
    password = args.password or getpass.getpass("Password: ")

    client = RemoteExecutionClient(
        host=host,
        port=port,
        use_tls=args.tls,
        verify_server=args.verify_server,
        cafile=args.cafile or config["tls"].get("cafile"),
        timeout=args.timeout,
    )

    try:
        client.connect()
        client.authenticate(args.username, password)
        if args.command:
            result = client.execute(args.command)
            print_command_result(result)
        else:
            interactive_loop(client)
        client.logout()
    except Exception as exc:
        print(f"Client error: {exc}", file=sys.stderr)
        return 1
    finally:
        client.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

