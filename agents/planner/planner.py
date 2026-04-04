"""
Planner Module

Converts a parsed action dict from the ActionParser into an ordered
execution plan (list of steps) for the Executor.  Handles single actions
as well as compound / multi-step OS management tasks.
"""


class Planner:
    def __init__(self):
        pass

    def create_plan(self, parsed_action):
        """Create an execution plan from a parsed action.

        A plan is always a list of step dicts.  Most actions map to a
        single step, but compound tasks (e.g. "diagnose then fix") can
        produce multiple steps.

        Args:
            parsed_action (dict): Output of ActionParser.parse(), containing
                'action_type' and 'parameters'.

        Returns:
            list[dict]: Ordered list of step dicts ready for the Executor.
        """
        action_type = parsed_action.get("action_type", "")
        parameters = parsed_action.get("parameters", {})

        # Delegate to specialised decomposers when available
        decomposer = self._get_decomposer(action_type)
        if decomposer:
            return decomposer(action_type, parameters)

        # Default: wrap the action as a single-step plan
        return [{"action_type": action_type, "parameters": parameters}]

    # ------------------------------------------------------------------
    # Decomposer dispatch
    # ------------------------------------------------------------------
    def _get_decomposer(self, action_type):
        """Return a decomposer function for compound action types."""
        decomposers = {
            "diagnostic": self._decompose_diagnostic,
            "security_audit": self._decompose_security_audit,
        }
        return decomposers.get(action_type)

    # ------------------------------------------------------------------
    # Diagnostic decomposer
    # ------------------------------------------------------------------
    def _decompose_diagnostic(self, action_type, parameters):
        """Decompose a diagnostic request into concrete check steps.

        If the target mentions multiple subsystems (disk, memory, cpu)
        they are split into individual diagnostic steps so each can
        succeed or fail independently.
        """
        target = parameters.get("target", "").lower()

        subsystems = []
        if any(kw in target for kw in ["disk", "storage", "space"]):
            subsystems.append("disk")
        if any(kw in target for kw in ["memory", "ram", "mem"]):
            subsystems.append("memory")
        if any(kw in target for kw in ["cpu", "processor", "load"]):
            subsystems.append("cpu")

        # If nothing specific matched or "all" requested, run everything
        if not subsystems or "all" in target:
            subsystems = ["disk", "memory", "cpu"]

        return [
            {"action_type": "diagnostic", "parameters": {"target": sub}}
            for sub in subsystems
        ]

    # ------------------------------------------------------------------
    # Security audit decomposer
    # ------------------------------------------------------------------
    def _decompose_security_audit(self, action_type, parameters):
        """Decompose a security audit into audit + summary steps.

        For now this is a single step, but the structure allows adding
        a remediation step in the future.
        """
        steps = [
            {"action_type": "security_audit", "parameters": parameters},
        ]
        return steps

    # ------------------------------------------------------------------
    # Utilities
    # ------------------------------------------------------------------
    def prioritize(self, plan):
        """Re-order a plan so that read-only / diagnostic steps run first.

        Args:
            plan (list[dict]): The plan to prioritise.

        Returns:
            list[dict]: Re-ordered plan.
        """
        priority_order = {
            "diagnostic": 0,
            "file_read": 1,
            "log_analysis": 2,
            "security_audit": 3,
            "shell_command": 4,
            "file_write": 5,
            "conversation": 6,
        }
        return sorted(
            plan,
            key=lambda step: priority_order.get(step.get("action_type", ""), 99),
        )

