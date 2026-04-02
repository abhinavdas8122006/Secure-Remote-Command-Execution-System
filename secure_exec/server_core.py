import socket
import ssl
import threading
from pathlib import Path
from typing import Optional

from secure_exec.audit import AuditLogger
from secure_exec.auth import authenticate, load_user_db
from secure_exec.commands import CommandValidationError, ExecutionResult, execute_command
from secure_exec.protocol import (
    ProtocolError,
    build_auth_fail_message,
    build_auth_ok_message,
    build_bye_message,
    build_error_message,
    build_pong_message,
    build_response_message,
    decode_text,
    read_message,
    write_message,
)


class RemoteExecutionServer:
    def __init__(self, config: dict, host: str, port: int, use_tls: bool = False) -> None:
        self.config = config
        self.host = host
        self.port = port
        self.use_tls = use_tls
        self.audit_logger = AuditLogger(config["audit_log_path"])
        self._shutdown = threading.Event()
        self._server_socket: Optional[socket.socket] = None
        self._ssl_context: Optional[ssl.SSLContext] = None
        self._client_threads = []
        self._bound_port: Optional[int] = None

    @property
    def bound_port(self) -> Optional[int]:
        return self._bound_port

    @property
    def transport(self) -> str:
        return "tls" if self.use_tls else "plain"

    def _get_ssl_context(self) -> ssl.SSLContext:
        if self._ssl_context is not None:
            return self._ssl_context

        certfile = Path(self.config["tls"]["certfile"])
        keyfile = Path(self.config["tls"]["keyfile"])
        if not certfile.exists() or not keyfile.exists():
            raise FileNotFoundError(
                "TLS is enabled but the certificate files are missing. "
                "Run ./scripts/generate_cert.sh first."
            )

        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(certfile=str(certfile), keyfile=str(keyfile))
        self._ssl_context = context
        return context

    def stop(self) -> None:
        self._shutdown.set()
        if self._server_socket is not None:
            try:
                self._server_socket.close()
            except OSError:
                pass

    def serve_forever(self) -> None:
        self._server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._server_socket.bind((self.host, self.port))
        self._server_socket.listen(int(self.config["backlog"]))
        self._server_socket.settimeout(1.0)
        self._bound_port = self._server_socket.getsockname()[1]

        try:
            while not self._shutdown.is_set():
                try:
                    client_socket, client_address = self._server_socket.accept()
                except socket.timeout:
                    continue
                except OSError:
                    if self._shutdown.is_set():
                        break
                    raise

                worker = threading.Thread(
                    target=self._handle_client,
                    args=(client_socket, client_address),
                    daemon=True,
                )
                worker.start()
                self._client_threads.append(worker)
        finally:
            self.stop()
            for worker in self._client_threads:
                worker.join(timeout=1.0)

    def _handle_client(self, raw_socket: socket.socket, client_address: tuple) -> None:
        peer_ip, peer_port = client_address
        client_label = f"{peer_ip}:{peer_port}"
        username = None
        connection = raw_socket
        stream = None

        try:
            if self.use_tls:
                connection = self._get_ssl_context().wrap_socket(raw_socket, server_side=True)

            connection.settimeout(float(self.config["socket_timeout_seconds"]))
            stream = connection.makefile("rwb")
            authenticated = False

            while not self._shutdown.is_set():
                try:
                    message_type, fields = read_message(stream)
                except EOFError:
                    break
                except ProtocolError as exc:
                    write_message(stream, *build_error_message(str(exc)))
                    break

                if not authenticated:
                    if message_type != "AUTH" or len(fields) != 2:
                        write_message(stream, *build_error_message("Authenticate first using AUTH."))
                        continue

                    candidate_username, password_hash = fields
                    if authenticate(load_user_db(self.config["user_db_path"]), candidate_username, password_hash):
                        username = candidate_username
                        authenticated = True
                        self.audit_logger.log_event(
                            event="auth",
                            status="ok",
                            username=username,
                            client_ip=peer_ip,
                            client_port=peer_port,
                            transport=self.transport,
                        )
                        write_message(stream, *build_auth_ok_message("Authentication successful."))
                    else:
                        self.audit_logger.log_event(
                            event="auth",
                            status="failed",
                            username=candidate_username,
                            client_ip=peer_ip,
                            client_port=peer_port,
                            transport=self.transport,
                        )
                        write_message(stream, *build_auth_fail_message("Authentication failed."))
                        break
                    continue

                if message_type == "PING":
                    nonce = fields[0] if fields else ""
                    write_message(stream, *build_pong_message(nonce))
                    continue

                if message_type == "CMD":
                    if len(fields) != 1:
                        write_message(stream, *build_error_message("CMD expects a single command payload."))
                        continue
                    try:
                        command_text = decode_text(fields[0])
                    except ProtocolError as exc:
                        write_message(stream, *build_error_message(str(exc)))
                        continue
                    try:
                        result = execute_command(command_text, self.config)
                    except CommandValidationError as exc:
                        result = ExecutionResult(
                            status="rejected",
                            command=command_text,
                            output=str(exc),
                            returncode=-1,
                            duration_ms=0.0,
                        )

                    self.audit_logger.log_event(
                        event="command",
                        status=result.status,
                        username=username,
                        client_ip=peer_ip,
                        client_port=peer_port,
                        transport=self.transport,
                        command=command_text,
                        returncode=result.returncode,
                        duration_ms=result.duration_ms,
                    )
                    write_message(
                        stream,
                        *build_response_message(
                            result.status,
                            result.returncode,
                            result.duration_ms,
                            result.output,
                        ),
                    )
                    continue

                if message_type == "LOGOUT":
                    write_message(stream, *build_bye_message("Session closed."))
                    break

                write_message(stream, *build_error_message(f"Unsupported message type: {message_type}"))
        except (ConnectionError, OSError, ssl.SSLError):
            pass
        finally:
            if stream is not None:
                try:
                    stream.close()
                except OSError:
                    pass
            try:
                connection.close()
            except OSError:
                pass
            self.audit_logger.log_event(
                event="disconnect",
                status="closed",
                username=username,
                client_ip=peer_ip,
                client_port=peer_port,
                transport=self.transport,
                session=client_label,
            )
