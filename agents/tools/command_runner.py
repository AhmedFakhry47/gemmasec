"""
Command Runner Tool

Provides safe, sandboxed shell command execution with blocklist filtering,
timeout enforcement, and structured output capture.
"""

import subprocess

# Commands that are never allowed to run
BLOCKED_PATTERNS = [
    "rm -rf /",
    "mkfs",
    "dd if=",
    ":(){:|:&};:",
    "shutdown",
    "reboot",
    "init 0",
    "init 6",
    "halt",
    "poweroff",
    "> /dev/sda",
    "mv / ",
]

# Maximum execution time (seconds)
DEFAULT_TIMEOUT = 30


class CommandRunner:
    """Execute shell commands safely with blocklist and timeout enforcement."""

    def __init__(self, timeout=DEFAULT_TIMEOUT, blocked_patterns=None):
        """Initialize the command runner.

        Args:
            timeout (int): Max seconds a command may run before being killed.
            blocked_patterns (list[str] | None): Additional patterns to block.
        """
        self.timeout = timeout
        self.blocked_patterns = list(BLOCKED_PATTERNS)
        if blocked_patterns:
            self.blocked_patterns.extend(blocked_patterns)

    def run(self, command):
        """Run a shell command and return structured output.

        Args:
            command (str): The shell command string to execute.

        Returns:
            dict: Keys — 'stdout', 'stderr', 'returncode', 'success'.

        Raises:
            PermissionError: If the command matches a blocked pattern.
            subprocess.TimeoutExpired: If the command exceeds the timeout.
        """
        self._safety_check(command)

        result = subprocess.run(
            command,
            shell=True,
            capture_output=True,
            text=True,
            timeout=self.timeout,
        )

        return {
            "stdout": result.stdout.strip(),
            "stderr": result.stderr.strip(),
            "returncode": result.returncode,
            "success": result.returncode == 0,
        }

    def run_safe(self, command):
        """Run a command and return output, catching all exceptions.

        Args:
            command (str): The shell command string.

        Returns:
            dict: Same structure as run(), but 'error' key added on failure.
        """
        try:
            return self.run(command)
        except PermissionError as e:
            return {"stdout": "", "stderr": str(e), "returncode": -1, "success": False, "error": "blocked"}
        except subprocess.TimeoutExpired:
            return {"stdout": "", "stderr": f"Command timed out after {self.timeout}s", "returncode": -1, "success": False, "error": "timeout"}
        except Exception as e:
            return {"stdout": "", "stderr": str(e), "returncode": -1, "success": False, "error": "exception"}

    def _safety_check(self, command):
        """Block known dangerous commands.

        Args:
            command (str): The command to validate.

        Raises:
            PermissionError: If command matches a blocked pattern.
        """
        lower = command.lower().strip()
        for pattern in self.blocked_patterns:
            if pattern in lower:
                raise PermissionError(f"Blocked dangerous command: '{command}'")

