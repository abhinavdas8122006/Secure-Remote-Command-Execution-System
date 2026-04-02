#!/usr/bin/env python3
import argparse
import json
import statistics
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List

from secure_exec.client_core import RemoteExecutionClient
from secure_exec.config import DEFAULT_CONFIG_PATH, PROJECT_ROOT, load_server_config


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Benchmark plain TCP vs TLS command latency")
    parser.add_argument(
        "--config",
        default=str(DEFAULT_CONFIG_PATH),
        help="Path to the JSON server configuration file.",
    )
    parser.add_argument("--host", help="Server host for both modes.")
    parser.add_argument("--username", required=True, help="Username for authentication.")
    parser.add_argument("--password", required=True, help="Password for authentication.")
    parser.add_argument(
        "--command",
        default="whoami",
        help="Whitelisted command used during benchmarking.",
    )
    parser.add_argument(
        "--iterations",
        type=int,
        default=5,
        help="Number of ping and command samples per mode.",
    )
    parser.add_argument(
        "--modes",
        nargs="+",
        choices=["plain", "tls"],
        default=["plain", "tls"],
        help="Transport modes to benchmark.",
    )
    parser.add_argument("--plain-port", type=int, help="Port for the plain TCP server.")
    parser.add_argument("--tls-port", type=int, help="Port for the TLS server.")
    parser.add_argument(
        "--verify-server",
        action="store_true",
        help="Verify the server certificate for TLS benchmarks.",
    )
    parser.add_argument("--cafile", help="CA or server certificate file for TLS verification.")
    return parser.parse_args()


def summarize(samples: List[float]) -> Dict[str, float]:
    if not samples:
        return {"count": 0, "avg_ms": 0.0, "min_ms": 0.0, "max_ms": 0.0, "stdev_ms": 0.0}
    return {
        "count": len(samples),
        "avg_ms": round(statistics.mean(samples), 3),
        "min_ms": round(min(samples), 3),
        "max_ms": round(max(samples), 3),
        "stdev_ms": round(statistics.pstdev(samples), 3) if len(samples) > 1 else 0.0,
    }


def run_mode(
    host: str,
    port: int,
    username: str,
    password: str,
    command: str,
    iterations: int,
    use_tls: bool,
    verify_server: bool,
    cafile: str,
) -> Dict[str, object]:
    ping_samples: List[float] = []
    rtt_samples: List[float] = []
    server_samples: List[float] = []
    statuses: List[str] = []

    client = RemoteExecutionClient(
        host=host,
        port=port,
        use_tls=use_tls,
        verify_server=verify_server,
        cafile=cafile,
        timeout=5.0,
    )
    client.connect()
    try:
        client.authenticate(username, password)
        for _ in range(iterations):
            ping_samples.append(client.ping())
            result = client.execute(command)
            rtt_samples.append(float(result["rtt_ms"]))
            server_samples.append(float(result["duration_ms"]))
            statuses.append(result["status"])
        client.logout()
    finally:
        client.close()

    return {
        "mode": "tls" if use_tls else "plain",
        "host": host,
        "port": port,
        "command": command,
        "iterations": iterations,
        "statuses": statuses,
        "ping": summarize(ping_samples),
        "command_rtt": summarize(rtt_samples),
        "server_exec": summarize(server_samples),
    }


def print_report(results: List[Dict[str, object]]) -> None:
    print("Mode    Port   Avg Ping(ms)   Avg RTT(ms)   Avg Server(ms)")
    for result in results:
        print(
            f"{result['mode']:<7} {result['port']:<6} "
            f"{result['ping']['avg_ms']:<14} "
            f"{result['command_rtt']['avg_ms']:<13} "
            f"{result['server_exec']['avg_ms']}"
        )

    plain = next((item for item in results if item["mode"] == "plain"), None)
    tls = next((item for item in results if item["mode"] == "tls"), None)
    if plain and tls:
        ping_delta = round(tls["ping"]["avg_ms"] - plain["ping"]["avg_ms"], 3)
        rtt_delta = round(tls["command_rtt"]["avg_ms"] - plain["command_rtt"]["avg_ms"], 3)
        server_delta = round(tls["server_exec"]["avg_ms"] - plain["server_exec"]["avg_ms"], 3)
        print()
        print(f"TLS ping overhead: {ping_delta} ms")
        print(f"TLS command RTT overhead: {rtt_delta} ms")
        print(f"TLS server execution overhead: {server_delta} ms")


def write_report(results: List[Dict[str, object]]) -> Path:
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    output_path = PROJECT_ROOT / "logs" / f"benchmark_{timestamp}.json"
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(results, indent=2), encoding="utf-8")
    return output_path


def main() -> int:
    args = parse_args()
    config = load_server_config(args.config)
    host = args.host or config["host"]
    plain_port = args.plain_port or config["port"]
    tls_port = args.tls_port or config["secure_port"]
    cafile = args.cafile or config["tls"].get("cafile")

    results: List[Dict[str, object]] = []
    for mode in args.modes:
        results.append(
            run_mode(
                host=host,
                port=tls_port if mode == "tls" else plain_port,
                username=args.username,
                password=args.password,
                command=args.command,
                iterations=args.iterations,
                use_tls=(mode == "tls"),
                verify_server=args.verify_server if mode == "tls" else False,
                cafile=cafile,
            )
        )

    print_report(results)
    report_path = write_report(results)
    print(f"\nSaved benchmark report to {report_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

