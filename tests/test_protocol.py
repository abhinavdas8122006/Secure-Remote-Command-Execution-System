import io
import unittest

from secure_exec.protocol import build_command_message, decode_text, read_message, write_message


class ProtocolTests(unittest.TestCase):
    def test_round_trip_command_frame(self) -> None:
        stream = io.BytesIO()
        write_message(stream, *build_command_message("uname -a"))
        stream.seek(0)
        message_type, fields = read_message(stream)
        self.assertEqual(message_type, "CMD")
        self.assertEqual(decode_text(fields[0]), "uname -a")


if __name__ == "__main__":
    unittest.main()

