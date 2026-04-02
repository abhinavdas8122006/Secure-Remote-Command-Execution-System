#!/usr/bin/env python3
import argparse
import getpass
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from secure_exec.auth import load_user_db, save_user_db, upsert_user
from secure_exec.config import DEFAULT_CONFIG_PATH, load_server_config


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Create or update a user for the CN project server")
    parser.add_argument("username", help="Username to create or update.")
    parser.add_argument("--password", help="Password for the user.")
    parser.add_argument(
        "--config",
        default=str(DEFAULT_CONFIG_PATH),
        help="Path to the JSON server configuration file.",
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    password = args.password or getpass.getpass("Password: ")
    config = load_server_config(args.config)
    user_db = load_user_db(config["user_db_path"])
    upsert_user(user_db, args.username, password)
    save_user_db(config["user_db_path"], user_db)
    print(f"Stored credentials for user `{args.username}` in {config['user_db_path']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

