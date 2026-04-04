"""
Log Parser Tool

Analyses system log files to surface errors, warnings, and other
notable entries.  Supports keyword search, severity filtering, and
summary generation.
"""

from collections import Counter
from pathlib import Path

# Default severity keywords ordered by importance
SEVERITY_KEYWORDS = {
    "critical": 5,
    "emergency": 5,
    "alert": 4,
    "error": 4,
    "fail": 3,
    "failed": 3,
    "panic": 3,
    "exception": 3,
    "warning": 2,
    "warn": 2,
    "denied": 2,
    "refused": 2,
    "timeout": 1,
    "retry": 1,
}


class LogParser:
    """Parse and analyse system log files."""

    def __init__(self):
        pass

    def parse(self, log_path, query=None, max_results=50):
        """Parse a log file and return notable entries.

        Args:
            log_path (str): Absolute or relative path to the log file.
            query (str | None): Optional extra search term.
            max_results (int): Maximum number of entries to return.

        Returns:
            dict: Keys — 'findings' (list), 'summary' (dict), 'total_lines'.

        Raises:
            FileNotFoundError: If the log file does not exist.
        """
        log_file = Path(log_path)
        if not log_file.exists():
            raise FileNotFoundError(f"Log file not found: {log_path}")

        with log_file.open(errors="replace") as f:
            lines = f.readlines()

        # Build keyword set
        keywords = set(SEVERITY_KEYWORDS.keys())
        if query:
            keywords.update(query.lower().split())

        findings = []
        severity_counts = Counter()

        for i, line in enumerate(lines):
            lower_line = line.lower()
            matched_keywords = [kw for kw in keywords if kw in lower_line]
            if matched_keywords:
                # Determine highest severity
                best_severity = max(
                    (SEVERITY_KEYWORDS.get(kw, 0) for kw in matched_keywords),
                    default=0,
                )
                finding = {
                    "line_number": i + 1,
                    "text": line.strip(),
                    "matched": matched_keywords,
                    "severity": best_severity,
                }
                findings.append(finding)
                for kw in matched_keywords:
                    severity_counts[kw] += 1

        # Sort by severity descending, then by line number
        findings.sort(key=lambda f: (-f["severity"], f["line_number"]))

        # Build summary
        summary = {
            "total_lines": len(lines),
            "matching_lines": len(findings),
            "keyword_counts": dict(severity_counts.most_common()),
        }

        return {
            "findings": findings[:max_results],
            "summary": summary,
            "total_lines": len(lines),
        }

    def format_report(self, parse_result, max_display=20):
        """Format parse results into a human-readable report string.

        Args:
            parse_result (dict): Output of parse().
            max_display (int): Max findings to include in the report.

        Returns:
            str: Formatted report.
        """
        summary = parse_result["summary"]
        findings = parse_result["findings"]

        lines = [
            "Log Analysis Report",
            f"  Total lines scanned: {summary['total_lines']}",
            f"  Matching entries: {summary['matching_lines']}",
            f"  Keyword breakdown: {summary['keyword_counts']}",
            "",
        ]

        if findings:
            lines.append("Top findings:")
            for f in findings[:max_display]:
                lines.append(
                    f"  [{f['severity']}] Line {f['line_number']}: {f['text']}"
                )
            remaining = len(findings) - max_display
            if remaining > 0:
                lines.append(f"  ... and {remaining} more.")
        else:
            lines.append("No notable entries found.")

        return "\n".join(lines)

