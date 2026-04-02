import base64
from typing import BinaryIO, Tuple


class ProtocolError(ValueError):
    """Raised when a protocol frame cannot be parsed safely."""


def encode_text(value: str) -> str:
    return base64.urlsafe_b64encode(value.encode("utf-8")).decode("ascii")


def decode_text(value: str) -> str:
    try:
        return base64.urlsafe_b64decode(value.encode("ascii")).decode("utf-8")
    except Exception as exc:
        raise ProtocolError(f"Invalid Base64 payload: {exc}") from exc


def frame_message(*parts: str) -> str:
    if not parts:
        raise ProtocolError("Cannot send an empty message.")

    normalized = []
    for part in parts:
        text = str(part)
        if "\n" in text or "\r" in text or "|" in text:
            raise ProtocolError("Raw message fields may not contain newlines or pipe characters.")
        normalized.append(text)
    return "|".join(normalized) + "\n"


def write_message(stream: BinaryIO, *parts: str) -> None:
    stream.write(frame_message(*parts).encode("utf-8"))
    stream.flush()


def read_message(stream: BinaryIO) -> Tuple[str, list]:
    line = stream.readline()
    if not line:
        raise EOFError("Socket closed by peer.")

    try:
        decoded = line.decode("utf-8").rstrip("\r\n")
    except UnicodeDecodeError as exc:
        raise ProtocolError(f"Message was not valid UTF-8: {exc}") from exc

    if not decoded:
        raise ProtocolError("Received an empty protocol frame.")

    parts = decoded.split("|")
    message_type = parts[0]
    if not message_type:
        raise ProtocolError("Received a protocol frame without a message type.")
    return message_type, parts[1:]


def build_auth_message(username: str, password_hash: str) -> Tuple[str, str, str]:
    return "AUTH", username, password_hash


def build_auth_ok_message(message: str) -> Tuple[str, str]:
    return "AUTH_OK", encode_text(message)


def build_auth_fail_message(message: str) -> Tuple[str, str]:
    return "AUTH_FAIL", encode_text(message)


def build_command_message(command: str) -> Tuple[str, str]:
    return "CMD", encode_text(command)


def build_response_message(status: str, returncode: int, duration_ms: float, output: str) -> Tuple[str, str, str, str, str]:
    return (
        "RESP",
        status,
        str(returncode),
        str(round(duration_ms, 3)),
        encode_text(output),
    )


def build_error_message(message: str) -> Tuple[str, str]:
    return "ERROR", encode_text(message)


def build_ping_message(nonce: str) -> Tuple[str, str]:
    return "PING", nonce


def build_pong_message(nonce: str) -> Tuple[str, str]:
    return "PONG", nonce


def build_logout_message() -> Tuple[str]:
    return ("LOGOUT",)


def build_bye_message(message: str) -> Tuple[str, str]:
    return "BYE", encode_text(message)

