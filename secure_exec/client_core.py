import socket
import ssl
import time
from typing import Optional

from secure_exec.auth import client_password_hash
from secure_exec.protocol import (
    build_auth_message,
    build_command_message,
    build_logout_message,
    build_ping_message,
    decode_text,
    read_message,
    write_message,
)


class RemoteExecutionClient:
    def __init__(
        self,
        host: str,
        port: int,
        use_tls: bool = False,
        verify_server: bool = False,
        cafile: Optional[str] = None,
        timeout: float = 5.0,
    ) -> None:
        self.host = host
        self.port = port
        self.use_tls = use_tls
        self.verify_server = verify_server
        self.cafile = cafile
        self.timeout = timeout
        self._socket: Optional[socket.socket] = None
        self._stream = None

    def __enter__(self):
        self.connect()
        return self

    def __exit__(self, exc_type, exc, tb):
        self.close()

    def _build_tls_context(self) -> ssl.SSLContext:
        if not self.verify_server:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            return context

        if self.cafile:
            context = ssl.create_default_context(cafile=self.cafile)
        else:
            context = ssl.create_default_context()
        return context

    def connect(self) -> None:
        raw_socket = socket.create_connection((self.host, self.port), timeout=self.timeout)
        if self.use_tls:
            context = self._build_tls_context()
            server_hostname = self.host if self.verify_server else None
            self._socket = context.wrap_socket(raw_socket, server_hostname=server_hostname)
        else:
            self._socket = raw_socket
        self._socket.settimeout(self.timeout)
        self._stream = self._socket.makefile("rwb")

    def _ensure_connected(self) -> None:
        if self._socket is None or self._stream is None:
            raise RuntimeError("Client is not connected.")

    def authenticate(self, username: str, password: str) -> str:
        self._ensure_connected()
        password_hash = client_password_hash(password)
        write_message(self._stream, *build_auth_message(username, password_hash))
        message_type, fields = read_message(self._stream)
        if message_type == "AUTH_OK":
            return decode_text(fields[0]) if fields else "Authentication successful."
        if message_type in {"AUTH_FAIL", "ERROR"}:
            detail = decode_text(fields[0]) if fields else "Authentication failed."
            raise RuntimeError(detail)
        raise RuntimeError(f"Unexpected server response during authentication: {message_type}")

    def ping(self) -> float:
        self._ensure_connected()
        nonce = str(time.time_ns())
        started = time.perf_counter()
        write_message(self._stream, *build_ping_message(nonce))
        message_type, fields = read_message(self._stream)
        if message_type != "PONG":
            detail = decode_text(fields[0]) if fields else message_type
            raise RuntimeError(f"Unexpected ping response: {detail}")
        if fields and fields[0] != nonce:
            raise RuntimeError("Server returned a mismatched ping nonce.")
        return round((time.perf_counter() - started) * 1000, 3)

    def execute(self, command: str) -> dict:
        self._ensure_connected()
        started = time.perf_counter()
        write_message(self._stream, *build_command_message(command))
        message_type, fields = read_message(self._stream)
        rtt_ms = round((time.perf_counter() - started) * 1000, 3)

        if message_type == "ERROR":
            return {
                "status": "error",
                "returncode": -1,
                "duration_ms": 0.0,
                "rtt_ms": rtt_ms,
                "output": decode_text(fields[0]) if fields else "Unknown protocol error.",
            }

        if message_type != "RESP" or len(fields) != 4:
            raise RuntimeError(f"Unexpected server response while executing command: {message_type}")

        return {
            "status": fields[0],
            "returncode": int(fields[1]),
            "duration_ms": float(fields[2]),
            "rtt_ms": rtt_ms,
            "output": decode_text(fields[3]),
        }

    def logout(self) -> None:
        if self._stream is None:
            return
        try:
            write_message(self._stream, *build_logout_message())
            read_message(self._stream)
        except Exception:
            pass

    def close(self) -> None:
        if self._stream is not None:
            try:
                self._stream.close()
            except OSError:
                pass
            self._stream = None
        if self._socket is not None:
            try:
                self._socket.close()
            except OSError:
                pass
            self._socket = None
