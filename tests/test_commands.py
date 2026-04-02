import unittest

from secure_exec.commands import CommandValidationError, execute_command, validate_command


TEST_CONFIG = {
    "allowed_commands": {
        "whoami": {"variants": [[]]},
        "echo": {"freeform": True, "max_args": 4, "max_arg_length": 20},
    },
    "command_timeout_seconds": 3,
    "max_output_bytes": 4096,
    "command_working_directory": ".",
}


class CommandTests(unittest.TestCase):
    def test_validate_command_accepts_whitelisted_command(self) -> None:
        tokens = validate_command("whoami", TEST_CONFIG["allowed_commands"])
        self.assertEqual(tokens, ["whoami"])

    def test_validate_command_rejects_non_whitelisted_command(self) -> None:
        with self.assertRaises(CommandValidationError):
            validate_command("rm -rf /", TEST_CONFIG["allowed_commands"])

    def test_execute_command_runs_without_shell(self) -> None:
        result = execute_command("echo hello", TEST_CONFIG)
        self.assertEqual(result.status, "ok")
        self.assertIn("hello", result.output)


if __name__ == "__main__":
    unittest.main()

