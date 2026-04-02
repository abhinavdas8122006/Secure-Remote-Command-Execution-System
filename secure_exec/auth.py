import hashlib
import hmac
import json
import secrets
from pathlib import Path
from typing import Dict


PBKDF2_ITERATIONS = 120000


def client_password_hash(password: str) -> str:
    return hashlib.sha256(password.encode("utf-8")).hexdigest()


def make_password_record_from_client_hash(client_hash: str, iterations: int = PBKDF2_ITERATIONS) -> str:
    salt = secrets.token_hex(16)
    derived_key = hashlib.pbkdf2_hmac(
        "sha256",
        client_hash.encode("ascii"),
        bytes.fromhex(salt),
        iterations,
    )
    return f"pbkdf2_sha256${iterations}${salt}${derived_key.hex()}"


def make_user_record(password: str) -> Dict[str, str]:
    return {"password_hash": make_password_record_from_client_hash(client_password_hash(password))}


def load_user_db(path: str) -> Dict[str, Dict[str, Dict[str, str]]]:
    user_db_path = Path(path)
    if not user_db_path.exists():
        return {"users": {}}
    with user_db_path.open("r", encoding="utf-8") as handle:
        data = json.load(handle)
    data.setdefault("users", {})
    return data


def save_user_db(path: str, data: Dict[str, Dict[str, Dict[str, str]]]) -> None:
    user_db_path = Path(path)
    user_db_path.parent.mkdir(parents=True, exist_ok=True)
    with user_db_path.open("w", encoding="utf-8") as handle:
        json.dump(data, handle, indent=2)


def verify_client_hash(stored_record: str, provided_client_hash: str) -> bool:
    algorithm, iteration_text, salt, expected_hash = stored_record.split("$", 3)
    if algorithm != "pbkdf2_sha256":
        raise ValueError(f"Unsupported password format: {algorithm}")

    actual_hash = hashlib.pbkdf2_hmac(
        "sha256",
        provided_client_hash.encode("ascii"),
        bytes.fromhex(salt),
        int(iteration_text),
    ).hex()
    return hmac.compare_digest(actual_hash, expected_hash)


def authenticate(user_db: Dict[str, Dict[str, Dict[str, str]]], username: str, provided_client_hash: str) -> bool:
    user_record = user_db.get("users", {}).get(username)
    if not user_record:
        return False
    return verify_client_hash(user_record["password_hash"], provided_client_hash)


def upsert_user(user_db: Dict[str, Dict[str, Dict[str, str]]], username: str, password: str) -> None:
    user_db.setdefault("users", {})
    user_db["users"][username] = make_user_record(password)

