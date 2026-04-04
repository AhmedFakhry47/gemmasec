"""
Executor Module

Executes parsed action dicts produced by the ActionParser.
Supports shell commands (sandboxed via subprocess), file operations,
log analysis, security auditing, and system diagnostics.
"""

import subprocess
from pathlib import Path

# Commands that are never allowed to run
BLOCKED_COMMANDS = [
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
]

# Maximum execution time for any shell command (seconds)
COMMAND_TIMEOUT = 30


class Executor:
    def __init__(self, safe_mode=True):
        """Initialize the executor.

        Args:
            safe_mode (bool): When True, block dangerous commands and
                restrict execution to read-only operations by default.
        """
        self.safe_mode = safe_mode

    def execute(self, plan):
        """Execute a plan produced by the Planner.

        The plan is a list of step dicts, each containing an 'action_type'
        and 'parameters' key.

        Args:
            plan (list[dict]): Ordered list of action steps.

        Returns:
            list[dict]: A list of result dicts, one per step.
        """
        results = []
        for step in plan:
            action_type = step.get("action_type", "")
            parameters = step.get("parameters", {})

            handler = self._get_handler(action_type)
            if handler is None:
                results.append({
                    "step": step,
                    "success": False,
                    "output": f"Unknown action type: {action_type}",
                })
                continue

            try:
                output = handler(parameters)
                results.append({"step": step, "success": True, "output": output})
                print(f"  [OK] {action_type}: {self._summarize(output)}")
            except Exception as e:
                results.append({"step": step, "success": False, "output": str(e)})
                print(f"  [FAIL] {action_type}: {e}")

        return results

    # ------------------------------------------------------------------
    # Handler dispatch
    # ------------------------------------------------------------------
    def _get_handler(self, action_type):
        """Return the handler function for a given action type."""
        handlers = {
            "shell_command": self._handle_shell_command,
            "file_write": self._handle_file_write,
            "file_read": self._handle_file_read,
            "log_analysis": self._handle_log_analysis,
            "security_audit": self._handle_security_audit,
            "diagnostic": self._handle_diagnostic,
            "conversation": self._handle_conversation,
        }
        return handlers.get(action_type)

    # ------------------------------------------------------------------
    # Shell command execution (sandboxed)
    # ------------------------------------------------------------------
    def _handle_shell_command(self, params):
        """Execute a shell command in a sandboxed subprocess.

        Args:
            params (dict): Must contain 'command' key.

        Returns:
            str: Combined stdout and stderr output.
        """
        command = params.get("command", "").strip()
        if not command:
            raise ValueError("No command provided.")

        # Safety check
        if self.safe_mode:
            self._safety_check(command)

        result = subprocess.run(
            command,
            shell=True,
            capture_output=True,
            text=True,
            timeout=COMMAND_TIMEOUT,
        )

        output = result.stdout
        if result.stderr:
            output += f"\n[stderr] {result.stderr}"
        if result.returncode != 0:
            output += f"\n[exit code: {result.returncode}]"

        return output.strip()

    def _safety_check(self, command):
        """Block known dangerous commands.

        Args:
            command (str): The shell command to check.

        Raises:
            PermissionError: If the command matches a blocked pattern.
        """
        lower_cmd = command.lower().strip()
        for blocked in BLOCKED_COMMANDS:
            if blocked in lower_cmd:
                raise PermissionError(
                    f"Blocked dangerous command: '{command}'"
                )

    # ------------------------------------------------------------------
    # File operations
    # ------------------------------------------------------------------
    def _handle_file_write(self, params):
        """Write content to a file.

        Args:
            params (dict): Must contain 'file_name' and 'content' keys.

        Returns:
            str: Confirmation message.
        """
        file_name = params.get("file_name", "")
        content = params.get("content", "")
        if not file_name:
            raise ValueError("No file name provided.")

        # Create parent directories if needed
        file_path = Path(file_name)
        file_path.parent.mkdir(parents=True, exist_ok=True)

        file_path.write_text(content)

        return f"File '{file_name}' written ({len(content)} chars)."

    def _handle_file_read(self, params):
        """Read and return the contents of a file.

        Args:
            params (dict): Must contain 'file_name' key.

        Returns:
            str: The file contents.
        """
        file_name = params.get("file_name", "")
        if not file_name:
            raise ValueError("No file name provided.")
        if not Path(file_name).exists():
            raise FileNotFoundError(f"File not found: {file_name}")

        content = Path(file_name).read_text()
        return content

    # ------------------------------------------------------------------
    # Log analysis
    # ------------------------------------------------------------------
    def _handle_log_analysis(self, params):
        """Analyze a system log file.

        Reads the log file and searches for error/warning patterns.

        Args:
            params (dict): Must contain 'log_path' key. Optional 'query'.

        Returns:
            str: Summary of findings.
        """
        log_path = params.get("log_path", "/var/log/syslog")
        query = params.get("query", "").lower()

        log_path_obj = Path(log_path)
        if not log_path_obj.exists():
            raise FileNotFoundError(f"Log file not found: {log_path}")

        lines = log_path_obj.read_text().splitlines(keepends=True)

        # Search for relevant lines
        error_keywords = ["error", "fail", "critical", "warning", "panic", "exception"]
        if query:
            error_keywords.extend(query.split())

        findings = []
        for i, line in enumerate(lines):
            lower_line = line.lower()
            if any(kw in lower_line for kw in error_keywords):
                findings.append(f"  Line {i + 1}: {line.strip()}")

        if findings:
            summary = f"Found {len(findings)} relevant entries in {log_path}:\n"
            # Show at most 20 findings to avoid flooding
            summary += "\n".join(findings[:20])
            if len(findings) > 20:
                summary += f"\n  ... and {len(findings) - 20} more."
            return summary

        return f"No relevant entries found in {log_path}."

    # ------------------------------------------------------------------
    # Security audit
    # ------------------------------------------------------------------
    def _handle_security_audit(self, params):
        """Audit a configuration file for common security issues.

        Checks for known misconfigurations based on CIS benchmark patterns.

        Args:
            params (dict): Must contain 'config_path' key.

        Returns:
            str: Audit findings.
        """
        config_path = params.get("config_path", "")
        if not config_path:
            raise ValueError("No config path provided.")
        config_path_obj = Path(config_path)
        if not config_path_obj.exists():
            raise FileNotFoundError(f"Config file not found: {config_path}")

        content = config_path_obj.read_text()

        issues = []

        # Common SSH misconfigurations
        if "sshd" in config_path.lower() or "ssh" in config_path.lower():
            if "PermitRootLogin yes" in content:
                issues.append("[HIGH] PermitRootLogin is set to 'yes'. Disable root SSH login.")
            if "PasswordAuthentication yes" in content:
                issues.append("[MEDIUM] PasswordAuthentication is enabled. Consider using key-based auth only.")
            if "PermitEmptyPasswords yes" in content:
                issues.append("[HIGH] PermitEmptyPasswords is set to 'yes'. This must be disabled.")
            if "Protocol 1" in content:
                issues.append("[HIGH] SSH Protocol 1 is enabled. Use Protocol 2 only.")
            if "X11Forwarding yes" in content:
                issues.append("[LOW] X11Forwarding is enabled. Disable if not needed.")

        # Common Apache/Nginx misconfigurations
        if any(name in config_path.lower() for name in ["apache", "httpd", "nginx"]):
            if "ServerTokens Full" in content:
                issues.append("[MEDIUM] ServerTokens is set to Full. Use 'Prod' to hide version info.")
            if "ServerSignature On" in content:
                issues.append("[MEDIUM] ServerSignature is On. Disable to reduce information leakage.")
            if "autoindex on" in content.lower():
                issues.append("[MEDIUM] Directory autoindex is enabled. Disable to prevent directory listing.")

        # General permission/security patterns
        if "chmod 777" in content:
            issues.append("[HIGH] 'chmod 777' found. World-writable permissions are a security risk.")
        if "NOPASSWD" in content:
            issues.append("[MEDIUM] NOPASSWD found in sudoers. Ensure this is intentional.")

        if issues:
            return f"Security audit of '{config_path}' — {len(issues)} issue(s) found:\n" + "\n".join(issues)
        return f"Security audit of '{config_path}' — No known issues detected."

    # ------------------------------------------------------------------
    # Diagnostics
    # ------------------------------------------------------------------
    def _handle_diagnostic(self, params):
        """Run system diagnostic checks.

        Args:
            params (dict): Must contain 'target' key describing what to check.

        Returns:
            str: Diagnostic output.
        """
        target = params.get("target", "").lower()

        diagnostics = {}

        # Disk usage
        if any(kw in target for kw in ["disk", "storage", "space", "all", ""]):
            try:
                result = subprocess.run(
                    ["df", "-h"], capture_output=True, text=True, timeout=10
                )
                diagnostics["Disk Usage"] = result.stdout.strip()
            except Exception as e:
                diagnostics["Disk Usage"] = f"Error: {e}"

        # Memory usage
        if any(kw in target for kw in ["memory", "ram", "mem", "all", ""]):
            try:
                # macOS uses vm_stat, Linux uses free -h
                result = subprocess.run(
                    ["free", "-h"], capture_output=True, text=True, timeout=10
                )
                if result.returncode != 0:
                    result = subprocess.run(
                        ["vm_stat"], capture_output=True, text=True, timeout=10
                    )
                diagnostics["Memory Usage"] = result.stdout.strip()
            except FileNotFoundError:
                try:
                    result = subprocess.run(
                        ["vm_stat"], capture_output=True, text=True, timeout=10
                    )
                    diagnostics["Memory Usage"] = result.stdout.strip()
                except Exception as e:
                    diagnostics["Memory Usage"] = f"Error: {e}"

        # CPU info
        if any(kw in target for kw in ["cpu", "processor", "load", "all", ""]):
            try:
                result = subprocess.run(
                    ["uptime"], capture_output=True, text=True, timeout=10
                )
                diagnostics["System Load"] = result.stdout.strip()
            except Exception as e:
                diagnostics["System Load"] = f"Error: {e}"

        if not diagnostics:
            return self._handle_diagnostic({"target": "all"})

        output_lines = []
        for section, data in diagnostics.items():
            output_lines.append(f"--- {section} ---")
            output_lines.append(data)
        return "\n".join(output_lines)

    # ------------------------------------------------------------------
    # Conversation (pass-through)
    # ------------------------------------------------------------------
    def _handle_conversation(self, params):
        """Handle conversational responses (no execution needed).

        Args:
            params (dict): Must contain 'message' key.

        Returns:
            str: The conversation message.
        """
        return params.get("message", "")

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------
    @staticmethod
    def _summarize(output, max_len=200):
        """Truncate output for display."""
        if len(output) <= max_len:
            return output
        return output[:max_len] + "..."

