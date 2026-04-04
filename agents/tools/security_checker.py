"""
Security Checker Tool

Audits configuration files for common security misconfigurations based
on CIS benchmarks and industry best practices.  Supports SSH, Apache/Nginx,
sudoers, and general file-permission checks.
"""

import re
from pathlib import Path


class SecurityIssue:
    """Represents a single security finding."""

    def __init__(self, severity, description, line_number=None, recommendation=""):
        """
        Args:
            severity (str): One of 'HIGH', 'MEDIUM', 'LOW', 'INFO'.
            description (str): What the issue is.
            line_number (int | None): Line in the config file, if applicable.
            recommendation (str): Suggested remediation.
        """
        self.severity = severity
        self.description = description
        self.line_number = line_number
        self.recommendation = recommendation

    def __repr__(self):
        loc = f" (line {self.line_number})" if self.line_number else ""
        return f"[{self.severity}]{loc} {self.description}"


class SecurityChecker:
    """Audit configuration files for known security misconfigurations."""

    def __init__(self):
        pass

    def audit(self, config_path):
        """Audit a configuration file and return a list of issues.

        Args:
            config_path (str): Path to the config file.

        Returns:
            list[SecurityIssue]: Found security issues.

        Raises:
            FileNotFoundError: If the config file does not exist.
        """
        config_file = Path(config_path)
        if not config_file.exists():
            raise FileNotFoundError(f"Config file not found: {config_path}")

        with config_file.open(errors="replace") as f:
            content = f.read()
            lines = content.splitlines()

        issues = []
        lower_path = config_path.lower()

        # SSH checks
        if "sshd" in lower_path or "ssh_config" in lower_path or "ssh" in lower_path:
            issues.extend(self._check_ssh(lines))

        # Web server checks
        if any(name in lower_path for name in ["apache", "httpd", "nginx"]):
            issues.extend(self._check_webserver(lines))

        # Sudoers checks
        if "sudoers" in lower_path:
            issues.extend(self._check_sudoers(lines))

        # General checks (always run)
        issues.extend(self._check_general(lines))

        return issues

    def format_report(self, config_path, issues):
        """Format audit issues into a human-readable report.

        Args:
            config_path (str): The audited file path.
            issues (list[SecurityIssue]): List of findings.

        Returns:
            str: Formatted report string.
        """
        if not issues:
            return f"Security audit of '{config_path}' — No known issues detected."

        header = f"Security audit of '{config_path}' — {len(issues)} issue(s) found:"
        body = "\n".join(f"  {issue}" for issue in issues)
        return f"{header}\n{body}"

    def _check_ssh(self, lines):
        issues = []
        for i, line in enumerate(lines, 1):
            stripped = line.strip()
            if stripped.startswith("#"):
                continue

            if re.match(r"PermitRootLogin\s+yes", stripped, re.IGNORECASE):
                issues.append(SecurityIssue(
                    "HIGH", "PermitRootLogin is set to 'yes'. Disable root SSH login.",
                    line_number=i,
                    recommendation="Set PermitRootLogin to 'no' or 'prohibit-password'.",
                ))
            if re.match(r"PasswordAuthentication\s+yes", stripped, re.IGNORECASE):
                issues.append(SecurityIssue(
                    "MEDIUM", "PasswordAuthentication is enabled. Consider key-based auth only.",
                    line_number=i,
                    recommendation="Set PasswordAuthentication to 'no'.",
                ))
            if re.match(r"PermitEmptyPasswords\s+yes", stripped, re.IGNORECASE):
                issues.append(SecurityIssue(
                    "HIGH", "PermitEmptyPasswords is set to 'yes'. Must be disabled.",
                    line_number=i,
                    recommendation="Set PermitEmptyPasswords to 'no'.",
                ))
            if re.match(r"Protocol\s+1", stripped, re.IGNORECASE):
                issues.append(SecurityIssue(
                    "HIGH", "SSH Protocol 1 is enabled. Use Protocol 2 only.",
                    line_number=i,
                    recommendation="Set Protocol to '2'.",
                ))
            if re.match(r"X11Forwarding\s+yes", stripped, re.IGNORECASE):
                issues.append(SecurityIssue(
                    "LOW", "X11Forwarding is enabled. Disable if not needed.",
                    line_number=i,
                    recommendation="Set X11Forwarding to 'no'.",
                ))
            if re.match(r"MaxAuthTries\s+(\d+)", stripped, re.IGNORECASE):
                val = int(re.match(r"MaxAuthTries\s+(\d+)", stripped).group(1))
                if val > 6:
                    issues.append(SecurityIssue(
                        "MEDIUM", f"MaxAuthTries is set to {val}. Should be 4 or less.",
                        line_number=i,
                        recommendation="Set MaxAuthTries to 4.",
                    ))

        return issues

    def _check_webserver(self, lines):
        issues = []
        for i, line in enumerate(lines, 1):
            stripped = line.strip()
            if stripped.startswith("#"):
                continue

            if re.search(r"ServerTokens\s+Full", stripped, re.IGNORECASE):
                issues.append(SecurityIssue(
                    "MEDIUM", "ServerTokens is set to Full. Hides version info with 'Prod'.",
                    line_number=i,
                    recommendation="Set ServerTokens to 'Prod'.",
                ))
            if re.search(r"ServerSignature\s+On", stripped, re.IGNORECASE):
                issues.append(SecurityIssue(
                    "MEDIUM", "ServerSignature is On. Reduces information leakage when Off.",
                    line_number=i,
                    recommendation="Set ServerSignature to 'Off'.",
                ))
            if re.search(r"autoindex\s+on", stripped, re.IGNORECASE):
                issues.append(SecurityIssue(
                    "MEDIUM", "Directory autoindex is enabled. Prevents directory listing when off.",
                    line_number=i,
                    recommendation="Set autoindex to 'off'.",
                ))
            if re.search(r"server_tokens\s+on", stripped, re.IGNORECASE):
                issues.append(SecurityIssue(
                    "MEDIUM", "Nginx server_tokens is on. Disable to hide version.",
                    line_number=i,
                    recommendation="Set server_tokens to 'off'.",
                ))

        return issues

    # ------------------------------------------------------------------
    # Sudoers checks
    # ------------------------------------------------------------------
    def _check_sudoers(self, lines):
        issues = []
        for i, line in enumerate(lines, 1):
            stripped = line.strip()
            if stripped.startswith("#"):
                continue

            if "NOPASSWD" in stripped:
                issues.append(SecurityIssue(
                    "MEDIUM", "NOPASSWD rule found. Ensure this is intentional.",
                    line_number=i,
                    recommendation="Remove NOPASSWD unless explicitly required.",
                ))
            if re.search(r"ALL\s*=\s*\(ALL\)\s+ALL", stripped):
                issues.append(SecurityIssue(
                    "HIGH", "Unrestricted sudo access granted. Limit privileges.",
                    line_number=i,
                    recommendation="Restrict sudo to specific commands.",
                ))

        return issues

    # ------------------------------------------------------------------
    # General checks (run on all config files)
    # ------------------------------------------------------------------
    def _check_general(self, lines):
        issues = []
        for i, line in enumerate(lines, 1):
            stripped = line.strip()

            if "chmod 777" in stripped:
                issues.append(SecurityIssue(
                    "HIGH", "'chmod 777' found. World-writable permissions are a security risk.",
                    line_number=i,
                    recommendation="Use more restrictive permissions (e.g. 755 or 644).",
                ))
            if "chmod 666" in stripped:
                issues.append(SecurityIssue(
                    "MEDIUM", "'chmod 666' found. World-read/write permissions are risky.",
                    line_number=i,
                    recommendation="Use more restrictive permissions (e.g. 644).",
                ))
            # Detect hardcoded passwords or secrets
            if (
                re.search(r"(password|passwd|secret|token)\s*=\s*\S+", stripped, re.IGNORECASE)
                and not stripped.startswith("#")
            ):
                issues.append(SecurityIssue(
                    "HIGH", "Possible hardcoded credential detected.",
                    line_number=i,
                    recommendation="Use environment variables or a secrets manager.",
                ))

        return issues

