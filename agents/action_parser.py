"""
Action Parser Module

Parses LLM output into structured action dictionaries for the GemmaSec agent.
Supports multiple extraction strategies: direct JSON, code-block extraction,
partial JSON repair, and keyword-based fallback for OS management tasks.
"""

import json
import re

# All supported action types and their required parameter keys
SUPPORTED_ACTIONS = {
    "shell_command": ["command"],
    "file_write": ["file_name", "content"],
    "file_read": ["file_name"],
    "log_analysis": ["log_path"],
    "security_audit": ["config_path"],
    "diagnostic": ["target"],
    "conversation": ["message"],
}


class ActionParser:
    def __init__(self):
        pass

    def parse(self, llm_output):
        """Parse LLM output into a structured action dict.

        Tries multiple strategies in order of reliability:
        1. Direct JSON parsing
        2. JSON extraction from markdown code blocks
        3. JSON extraction via brace matching
        4. Keyword-based heuristic fallback

        Args:
            llm_output (str): Raw text output from the LLM.

        Returns:
            dict: A dictionary with 'action_type' and 'parameters' keys.

        Raises:
            ValueError: If no actionable content can be extracted.
        """
        if not llm_output or not llm_output.strip():
            raise ValueError("Empty LLM output received.")

        text = llm_output.strip()

        # Strategy 1: Direct JSON parsing
        result = self._parse_direct_json(text)
        if result:
            return result

        # Strategy 2: Extract JSON from markdown code blocks
        result = self._parse_code_block_json(text)
        if result:
            return result

        # Strategy 3: Extract JSON via brace matching
        result = self._parse_brace_json(text)
        if result:
            return result

        # Strategy 4: Keyword-based heuristic fallback for OS tasks
        result = self._parse_keyword_fallback(text)
        if result:
            return result

        raise ValueError("Unable to interpret LLM output with available rules.")

    # ------------------------------------------------------------------
    # Strategy 1: Direct JSON
    # ------------------------------------------------------------------
    def _parse_direct_json(self, text):
        """Attempt to parse the entire text as a JSON object."""
        try:
            data = json.loads(text)
            return self._validate_action_dict(data)
        except (json.JSONDecodeError, TypeError):
            return None

    # ------------------------------------------------------------------
    # Strategy 2: Markdown code-block extraction
    # ------------------------------------------------------------------
    def _parse_code_block_json(self, text):
        """Extract JSON from ```json ... ``` or ``` ... ``` code blocks."""
        pattern = r"```(?:json)?\s*\n?(.*?)\n?\s*```"
        matches = re.findall(pattern, text, re.DOTALL)
        for match in matches:
            try:
                data = json.loads(match.strip())
                result = self._validate_action_dict(data)
                if result:
                    return result
            except (json.JSONDecodeError, TypeError):
                continue
        return None

    # ------------------------------------------------------------------
    # Strategy 3: Brace-matching extraction
    # ------------------------------------------------------------------
    def _parse_brace_json(self, text):
        """Find and parse the first {...} JSON object in the text."""
        depth = 0
        start = None
        for i, ch in enumerate(text):
            if ch == "{":
                if depth == 0:
                    start = i
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0 and start is not None:
                    candidate = text[start : i + 1]
                    try:
                        data = json.loads(candidate)
                        result = self._validate_action_dict(data)
                        if result:
                            return result
                    except (json.JSONDecodeError, TypeError):
                        pass
                    start = None
        # If we found an opening brace but no closing one, try to repair
        if start is not None:
            return self._try_repair_json(text[start:])
        return None

    # ------------------------------------------------------------------
    # Strategy 4: Keyword-based heuristic fallback
    # ------------------------------------------------------------------
    def _parse_keyword_fallback(self, text):
        """Use keyword heuristics to infer action type from natural language."""
        lower = text.lower()

        # Shell command patterns
        shell_patterns = [
            r"(?:run|execute|do)\s+(?:the\s+)?(?:command\s+)?[`'\"](.+?)[`'\"]",
            r"(?:run|execute)\s+(.+?)(?:\.|$)",
            r"^\s*(ls|cd|cat|grep|find|mkdir|rm|cp|mv|chmod|chown|ps|kill|top|df|du|apt|yum|pip|docker|systemctl|journalctl|uname|whoami|pwd|echo|touch|head|tail|wc|sort|awk|sed)\b(.*)$",
        ]
        for pattern in shell_patterns:
            match = re.search(pattern, text, re.IGNORECASE | re.MULTILINE)
            if match:
                cmd = match.group(0).strip().rstrip(".")
                # If we matched the raw-command pattern (3rd), use full match
                if pattern == shell_patterns[2]:
                    cmd = match.group(0).strip()
                else:
                    cmd = match.group(1).strip().rstrip(".")
                return {
                    "action_type": "shell_command",
                    "parameters": {"command": cmd},
                }

        # File write patterns
        file_write_match = re.search(
            r"(?:write|create|make)\s+(?:a\s+)?file\s+(?:called\s+)?['\"]?(\S+?)['\"]?"
            r"(?:\s+(?:with|containing)\s+['\"](.+?)['\"])?",
            text,
            re.IGNORECASE,
        )
        if file_write_match:
            return {
                "action_type": "file_write",
                "parameters": {
                    "file_name": file_write_match.group(1),
                    "content": file_write_match.group(2) or "",
                },
            }

        # File read patterns
        file_read_match = re.search(
            r"(?:read|show|display|cat|view)\s+(?:the\s+)?(?:file\s+)?['\"]?(\S+\.\w+)['\"]?",
            text,
            re.IGNORECASE,
        )
        if file_read_match:
            return {
                "action_type": "file_read",
                "parameters": {"file_name": file_read_match.group(1)},
            }

        # Log analysis patterns
        if any(kw in lower for kw in ["log", "analyze log", "check log", "parse log"]):
            log_match = re.search(r"['\"]?(/\S+\.log|/var/log/\S+)['\"]?", text)
            return {
                "action_type": "log_analysis",
                "parameters": {
                    "log_path": log_match.group(1) if log_match else "/var/log/syslog",
                    "query": text,
                },
            }

        # Security audit patterns
        if any(kw in lower for kw in ["security", "audit", "vulnerability", "misconfiguration", "hardening"]):
            cfg_match = re.search(r"['\"]?(/\S+(?:\.conf|\.cfg|\.ini))['\"]?", text)
            return {
                "action_type": "security_audit",
                "parameters": {
                    "config_path": cfg_match.group(1) if cfg_match else "",
                },
            }

        # Diagnostic patterns
        if any(kw in lower for kw in ["diagnose", "diagnostic", "health", "status", "check disk", "check memory", "check cpu", "uptime"]):
            return {
                "action_type": "diagnostic",
                "parameters": {"target": text},
            }

        return None

    # ------------------------------------------------------------------
    # JSON repair for truncated output
    # ------------------------------------------------------------------
    def _try_repair_json(self, partial):
        """Attempt to repair truncated JSON by closing open braces/brackets."""
        open_braces = partial.count("{") - partial.count("}")
        open_brackets = partial.count("[") - partial.count("]")
        repaired = partial + ("]" * open_brackets) + ("}" * open_braces)
        try:
            data = json.loads(repaired)
            return self._validate_action_dict(data)
        except (json.JSONDecodeError, TypeError):
            return None

    # ------------------------------------------------------------------
    # Validation
    # ------------------------------------------------------------------
    def _validate_action_dict(self, data):
        """Validate that a parsed dict has the expected action structure.

        Args:
            data: Parsed JSON data (should be a dict).

        Returns:
            dict or None: Validated action dict, or None if invalid.
        """
        if not isinstance(data, dict):
            return None

        action_type = data.get("action_type")
        parameters = data.get("parameters", {})

        if not action_type:
            return None

        if not isinstance(parameters, dict):
            parameters = {}

        return {
            "action_type": action_type,
            "parameters": parameters,
        }

    def validate(self, action):
        """Validate an action dict against known action type schemas.

        Args:
            action (dict): The action dictionary to validate.

        Returns:
            bool: True if valid.

        Raises:
            ValueError: If the action is invalid.
        """
        action_type = action.get("action_type")
        parameters = action.get("parameters", {})

        if not isinstance(parameters, dict):
            raise ValueError("Parameters must be a dictionary.")

        if action_type in SUPPORTED_ACTIONS:
            required_keys = SUPPORTED_ACTIONS[action_type]
            for key in required_keys:
                if key not in parameters:
                    raise ValueError(
                        f"Missing required parameter '{key}' for action type '{action_type}'."
                    )

        return True

