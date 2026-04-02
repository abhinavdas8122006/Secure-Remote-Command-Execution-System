import json
from pathlib import Path
from typing import Any, Dict


PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_CONFIG_PATH = PROJECT_ROOT / "config" / "server_config.json"


def _resolve_path(value: str) -> str:
    path = Path(value)
    if not path.is_absolute():
        path = PROJECT_ROOT / path
    return str(path)


def load_server_config(config_path: str = None) -> Dict[str, Any]:
    path = Path(config_path) if config_path else DEFAULT_CONFIG_PATH
    if not path.is_absolute():
        path = PROJECT_ROOT / path

    with path.open("r", encoding="utf-8") as handle:
        config = json.load(handle)

    config["audit_log_path"] = _resolve_path(config["audit_log_path"])
    config["user_db_path"] = _resolve_path(config["user_db_path"])
    config["command_working_directory"] = _resolve_path(config["command_working_directory"])

    tls_config = config.setdefault("tls", {})
    for key in ("certfile", "keyfile", "cafile"):
        value = tls_config.get(key)
        if value:
            tls_config[key] = _resolve_path(value)

    return config

