# Secure Remote Command Execution System

This repository implements the mini-project described in the CN project brief: a secure remote command execution system built on a TCP client-server architecture with authentication, a structured application-layer protocol, audit logging, command whitelisting, and plain-vs-TLS performance benchmarking.

## Features

- TCP client and multi-client server
- Client authentication with hashed credentials
- Simple application-layer wire protocol using `AUTH`, `CMD`, `RESP`, `PING`, `PONG`, and `LOGOUT`
- Safe command execution with a whitelist and no shell invocation
- JSONL audit logging for authentication attempts and command activity
- Optional TLS mode for encrypted communication
- Benchmark script to compare plain TCP against TLS overhead
- Standard-library-only Python implementation

## Project Layout

- `server.py`: CLI entrypoint for the remote execution server
- `client.py`: CLI entrypoint for the authenticated client
- `benchmark.py`: Measures RTT and command latency in plain and TLS modes
- `secure_exec/`: Shared protocol, auth, command, config, audit, and runtime logic
- `config/server_config.json`: Default runtime settings and command whitelist
- `config/users.json`: User database with a demo account
- `scripts/create_user.py`: Adds or updates users in the local credential store
- `scripts/generate_cert.sh`: Generates a self-signed certificate for TLS mode
- `tests/`: Unit and integration tests

## Default Demo Credentials

- Username: `student`
- Password: `cn_project_demo`

The client hashes the password before sending it. For real deployments, TLS mode should be used to protect the credential hash from replay.

## Quick Start

### 1. Start the plain TCP server

```bash
python3 server.py
```

### 2. Connect with the client

```bash
python3 client.py --username student --password cn_project_demo
```

You can then run commands such as:

- `date`
- `uptime`
- `whoami`
- `pwd`
- `uname -a`
- `ls -l`
- `echo hello CN project`

Type `ping` in the client to measure round-trip time, or `logout` to end the session.

## TLS Mode

Generate a local self-signed certificate:

```bash
./scripts/generate_cert.sh
```

Start the secure server:

```bash
python3 server.py --tls
```

Connect securely:

```bash
python3 client.py --tls --port 5443 --username student --password cn_project_demo
```

If you want certificate verification instead of demo mode:

```bash
python3 client.py \
  --tls \
  --port 5443 \
  --verify-server \
  --cafile config/certs/server.crt \
  --username student \
  --password cn_project_demo
```

## Benchmarking Plain vs TLS Overhead

Run one plain server on port `5000` and one TLS server on port `5443`, then execute:

```bash
python3 benchmark.py --username student --password cn_project_demo --iterations 5
```

The benchmark reports:

- Average ping RTT
- Average end-to-end command latency
- Average server-side command execution time
- Estimated overhead of TLS compared with plain TCP

Benchmark reports are also written to `logs/`.

## Managing Users

Create or update a user:

```bash
python3 scripts/create_user.py alice --password strongpass123
```

If `--password` is omitted, the script will prompt for it securely.

## Running Tests

```bash
python3 -m unittest discover -s tests -v
```

## Protocol Summary

The project uses a newline-delimited application-layer protocol with pipe-separated fields:

- `AUTH|username|password_hash`
- `CMD|base64(command_string)`
- `RESP|status|returncode|duration_ms|base64(command_output)`
- `PING|nonce`
- `PONG|nonce`
- `LOGOUT`

Text fields that may contain spaces or newlines are Base64-encoded to keep the wire format simple and robust.

## Notes

- Commands are executed with `subprocess.run(..., shell=False)` to avoid shell injection.
- The whitelist is defined in `config/server_config.json`.
- Audit logs are stored in JSONL format at `logs/audit.log`.
- The implementation is intentionally classroom-friendly and easy to inspect, while still demonstrating secure networking concepts from the project brief.

