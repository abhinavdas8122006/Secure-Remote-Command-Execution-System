import json
import socket
import tempfile
import threading
import time
import unittest
from pathlib import Path

from secure_exec.auth import make_user_record
from secure_exec.client_core import RemoteExecutionClient
from secure_exec.server_core import RemoteExecutionServer


def can_bind_local_socket() -> bool:
    probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        probe.bind(("127.0.0.1", 0))
        return True
    except PermissionError:
        return False
    finally:
        probe.close()


class ClientServerIntegrationTests(unittest.TestCase):
    @unittest.skipUnless(can_bind_local_socket(), "Local socket binding is blocked in this environment.")
    def test_plain_client_server_round_trip(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            temp_path = Path(temp_dir)
            user_db_path = temp_path / "users.json"
            audit_log_path = temp_path / "audit.log"
            user_db_path.write_text(
                json.dumps({"users": {"student": make_user_record("integrationpass")}}),
                encoding="utf-8",
            )

            config = {
                "backlog": 5,
                "socket_timeout_seconds": 5,
                "command_timeout_seconds": 5,
                "max_output_bytes": 4096,
                "audit_log_path": str(audit_log_path),
                "user_db_path": str(user_db_path),
                "command_working_directory": str(temp_path),
                "tls": {},
                "allowed_commands": {
                    "echo": {"freeform": True, "max_args": 4, "max_arg_length": 20},
                },
            }

            server = RemoteExecutionServer(config=config, host="127.0.0.1", port=0, use_tls=False)
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()

            started = time.time()
            while server.bound_port is None and time.time() - started < 2:
                time.sleep(0.05)

            self.assertIsNotNone(server.bound_port)

            client = RemoteExecutionClient(
                host="127.0.0.1",
                port=server.bound_port,
                use_tls=False,
                timeout=5.0,
            )
            try:
                client.connect()
                client.authenticate("student", "integrationpass")
                result = client.execute("echo hello")
                self.assertEqual(result["status"], "ok")
                self.assertIn("hello", result["output"])
                client.logout()
            finally:
                client.close()
                server.stop()
                thread.join(timeout=2.0)

            self.assertTrue(audit_log_path.exists())


if __name__ == "__main__":
    unittest.main()
