import shlex
import subprocess
import time
from dataclasses import dataclass
from typing import Dict, List


class CommandValidationError(ValueError):
    """Raised when a requested command is not allowed by policy."""


@dataclass
class ExecutionResult:
    status: str
    command: str
    output: str
    returncode: int
    duration_ms: float
    truncated: bool = False


def _parse_command(command_text: str) -> List[str]:
    try:
        tokens = shlex.split(command_text, posix=True)
    except ValueError as exc:
        raise CommandValidationError(f"Command could not be parsed: {exc}") from exc
    if not tokens:
        raise CommandValidationError("Command cannot be empty.")
    return tokens


def validate_command(command_text: str, allowed_commands: Dict[str, Dict[str, object]]) -> List[str]:
    stripped = command_text.strip()
    if not stripped:
        raise CommandValidationError("Command cannot be blank.")
    if len(stripped) > 256:
        raise CommandValidationError("Command is too long.")

    tokens = _parse_command(stripped)
    program = tokens[0]
    args = tokens[1:]
    rule = allowed_commands.get(program)
    if rule is None:
        raise CommandValidationError(f"Command `{program}` is not whitelisted.")

    if rule.get("freeform"):
        max_args = int(rule.get("max_args", 10))
        max_arg_length = int(rule.get("max_arg_length", 80))
        if len(args) > max_args:
            raise CommandValidationError(f"`{program}` accepts at most {max_args} arguments.")
        for argument in args:
            if len(argument) > max_arg_length:
                raise CommandValidationError(f"Argument `{argument}` is too long.")
            if "\n" in argument or "\r" in argument:
                raise CommandValidationError("Arguments may not contain newline characters.")
        return tokens

    allowed_variants = rule.get("variants", [])
    if args not in allowed_variants:
        allowed_display = ", ".join([" ".join([program] + variant).strip() for variant in allowed_variants])
        raise CommandValidationError(
            f"Arguments for `{program}` are not allowed. Permitted forms: {allowed_display}"
        )
    return tokens


def _truncate_output(output: str, max_output_bytes: int) -> (str, bool):
    encoded = output.encode("utf-8", errors="replace")
    if len(encoded) <= max_output_bytes:
        return output, False
    truncated = encoded[:max_output_bytes].decode("utf-8", errors="ignore")
    return truncated + "\n[output truncated by server]", True


def execute_command(command_text: str, config: Dict[str, object]) -> ExecutionResult:
    tokens = validate_command(command_text, config["allowed_commands"])
    started = time.perf_counter()
    try:
        completed = subprocess.run(
            tokens,
            capture_output=True,
            text=True,
            timeout=float(config["command_timeout_seconds"]),
            cwd=config["command_working_directory"],
            shell=False,
        )
        duration_ms = round((time.perf_counter() - started) * 1000, 3)
        output = (completed.stdout or "") + (completed.stderr or "")
        if not output.strip():
            output = "<no output>"
        output, truncated = _truncate_output(output, int(config["max_output_bytes"]))
        return ExecutionResult(
            status="ok" if completed.returncode == 0 else "error",
            command=command_text,
            output=output,
            returncode=completed.returncode,
            duration_ms=duration_ms,
            truncated=truncated,
        )
    except subprocess.TimeoutExpired:
        duration_ms = round((time.perf_counter() - started) * 1000, 3)
        return ExecutionResult(
            status="timeout",
            command=command_text,
            output=f"Command timed out after {config['command_timeout_seconds']} seconds.",
            returncode=-1,
            duration_ms=duration_ms,
        )

