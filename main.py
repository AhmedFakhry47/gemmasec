import argparse
import os
import warnings

import torch
from transformers import AutoModelForCausalLM, AutoTokenizer

from agents.action_parser import ActionParser
from agents.executor.executor import Executor
from agents.feedback.feedback import Feedback
from agents.logging.logger import Logger
from agents.memory.memory_manager import MemoryManager
from agents.planner.planner import Planner

# Suppress warnings for cleaner output
warnings.filterwarnings("ignore")

# ---------------------------------------------------------------------------
# Model configuration
# ---------------------------------------------------------------------------
# Override via CLI flag (--model) or env var GEMMASEC_MODEL.
DEFAULT_MODEL = "google/gemma-3-4b-it"

# Approximate parameter counts (in billions) for known Gemma-3 variants.
# Used only for the startup quality warning — unknown models skip the check.
_KNOWN_MODEL_SIZES_B: dict[str, float] = {
    "google/gemma-3-270m-it": 0.27,
    "google/gemma-3-1b-it": 1.0,
    "google/gemma-3-4b-it": 4.0,
    "google/gemma-3-12b-it": 12.0,
    "google/gemma-3-27b-it": 27.0,
}

# Models below this size (in B params) trigger a quality warning at startup.
_SMALL_MODEL_THRESHOLD_B = 1.0


def _resolve_model_id() -> str:
    """Determine which model to use from CLI args or environment variable.

    Priority: CLI --model flag > env var GEMMASEC_MODEL > DEFAULT_MODEL.
    """
    parser = argparse.ArgumentParser(
        description="GemmaSec — AI-powered OS management agent",
    )
    parser.add_argument(
        "--model",
        type=str,
        default=None,
        help=f"HuggingFace model ID (default: {DEFAULT_MODEL})",
    )
    args, _ = parser.parse_known_args()

    if args.model:
        return args.model
    return os.environ.get("GEMMASEC_MODEL", DEFAULT_MODEL)


def _warn_if_small_model(model_id: str) -> None:
    """Print a warning when the chosen model is likely too small for
    reliable structured-output generation."""
    size_b = _KNOWN_MODEL_SIZES_B.get(model_id)

    if size_b is None:
        # Unknown model — skip the check
        return

    if size_b < _SMALL_MODEL_THRESHOLD_B:
        print(
            "\n"
            "⚠️  WARNING: The selected model is very small "
            f"({model_id}, ~{size_b}B params).\n"
            "   Models under 1B parameters often produce garbled or "
            "non-JSON output and may\n"
            "   not follow the system prompt reliably.\n"
            "\n"
            "   Recommended alternatives (set via --model or GEMMASEC_MODEL env var):\n"
            "     • google/gemma-3-1b-it   — minimum viable (1B params)\n"
            "     • google/gemma-3-4b-it   — recommended   (4B params)\n"
            "     • google/gemma-3-12b-it  — high quality   (12B params)\n"
        )


def _get_device() -> torch.device:
    """Select the best available accelerator.

    Priority: CUDA (NVIDIA GPU) > MPS (Apple Silicon) > CPU.
    """
    if torch.cuda.is_available():
        return torch.device("cuda")
    if hasattr(torch.backends, "mps") and torch.backends.mps.is_available():
        return torch.device("mps")
    return torch.device("cpu")


def _dtype_for_device(device: torch.device) -> torch.dtype:
    """Return the recommended dtype for *device*.

    • CUDA  → bfloat16 (widely supported on Ampere+)
    • MPS   → float32  (float16 causes inf/nan in softmax during sampling;
                         bfloat16 is unsupported on MPS altogether)
    • CPU   → float32  (safest, avoids slow half-precision emulation)
    """
    if device.type == "cuda":
        return torch.bfloat16
    # MPS and CPU both use float32 for numerical stability
    return torch.float32


# ---------------------------------------------------------------------------
# System prompt — defines the agent's role and output contract
# ---------------------------------------------------------------------------
SYSTEM_PROMPT = (
    "You are GemmaSec, an autonomous operating system management agent. "
    "Your role is to translate natural language requests into actionable OS operations.\n\n"
    "You MUST respond with ONLY a single valid JSON object. No explanation, no markdown, no extra text.\n\n"
    "Supported action types:\n"
    '  - "shell_command": Execute a shell command. Parameters: {"command": "<shell command>"}\n'
    '  - "file_write": Create or write a file. Parameters: {"file_name": "<path>", "content": "<content>"}\n'
    '  - "file_read": Read a file. Parameters: {"file_name": "<path>"}\n'
    '  - "log_analysis": Analyze a log file. Parameters: {"log_path": "<path>", "query": "<what to look for>"}\n'
    '  - "security_audit": Audit a config file. Parameters: {"config_path": "<path>"}\n'
    '  - "diagnostic": Run a system diagnostic. Parameters: {"target": "<what to diagnose>"}\n'
    '  - "conversation": General conversation. Parameters: {"message": "<response>"}\n\n'
    "Examples:\n"
    'User: "List all files in /tmp"\n'
    'Response: {"action_type": "shell_command", "parameters": {"command": "ls -la /tmp"}}\n\n'
    'User: "Check disk usage"\n'
    'Response: {"action_type": "diagnostic", "parameters": {"target": "disk_usage"}}\n\n'
    'User: "Hello, who are you?"\n'
    'Response: {"action_type": "conversation", "parameters": {"message": "Hello! I am GemmaSec, your OS management assistant. I can run commands, analyze logs, audit security configurations, and more."}}\n'
)


def initialize_llm(model_id: str):
    """Initialize the LLM model and tokenizer with hardware acceleration.

    Automatically selects the best available device (CUDA → MPS → CPU) and
    loads the model with the appropriate dtype for that device.

    Args:
        model_id: HuggingFace model identifier to load.

    Returns:
        tuple: (model, tokenizer, device)
    """
    device = _get_device()
    dtype = _dtype_for_device(device)
    print(f"Loading model '{model_id}' on {device.type.upper()} (dtype={dtype}) ...")

    tokenizer = AutoTokenizer.from_pretrained(model_id, trust_remote_code=True)
    model = AutoModelForCausalLM.from_pretrained(
        model_id,
        trust_remote_code=True,
        torch_dtype=dtype,
    )
    model.to(device)
    model.eval()
    return model, tokenizer, device


def build_prompt(tokenizer, user_command, conversation_history=None):
    """Build a properly structured prompt with separated system and user roles.

    Args:
        tokenizer: The model tokenizer (for chat template support).
        user_command: The current user input string.
        conversation_history: Optional list of prior turns for context.

    Returns:
        str: The formatted prompt string ready for tokenization.
    """
    messages = [
        {"role": "system", "content": SYSTEM_PROMPT},
    ]

    # Include recent conversation history for context (last 4 turns max)
    if conversation_history:
        for turn in conversation_history[-4:]:
            messages.append(turn)

    messages.append({"role": "user", "content": user_command})

    # Use the tokenizer's chat template if available, otherwise manual format
    try:
        prompt = tokenizer.apply_chat_template(
            messages, tokenize=False, add_generation_prompt=True
        )
    except Exception:
        # Manual fallback if chat template is not supported
        prompt = f"<start_of_turn>system\n{SYSTEM_PROMPT}<end_of_turn>\n"
        if conversation_history:
            for turn in conversation_history[-4:]:
                role = turn["role"]
                content = turn["content"]
                prompt += f"<start_of_turn>{role}\n{content}<end_of_turn>\n"
        prompt += f"<start_of_turn>user\n{user_command}<end_of_turn>\n<start_of_turn>model\n"

    return prompt


def _sanitize_llm_output(raw: str) -> str:
    """Clean garbled LLM output and attempt to extract valid JSON.

    Handles common failure modes:
    • Markdown code fences (```json ... ```)
    • Non-ASCII garbage / emoji spam
    • Multiple JSON objects (takes the first)
    • Trailing text after the closing brace
    """
    import re

    text = raw.strip()

    # Strip markdown code fences
    fence_match = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", text, re.DOTALL)
    if fence_match:
        text = fence_match.group(1).strip()

    # Try to extract the first JSON object { ... }
    brace_start = text.find("{")
    if brace_start != -1:
        depth = 0
        for i in range(brace_start, len(text)):
            if text[i] == "{":
                depth += 1
            elif text[i] == "}":
                depth -= 1
                if depth == 0:
                    text = text[brace_start : i + 1]
                    break

    # Remove non-ASCII characters that break JSON parsing
    text = text.encode("ascii", errors="ignore").decode("ascii")

    return text.strip()


def interpret_command(llm, tokenizer, device, user_command, conversation_history=None):
    """Interpret user command through the LLM with separated system/user prompts.

    Args:
        llm: The loaded language model.
        tokenizer: The model tokenizer.
        device: The torch device the model is running on.
        user_command: The user's natural language input.
        conversation_history: Optional list of prior conversation turns.

    Returns:
        str: The raw LLM response text.
    """
    prompt = build_prompt(tokenizer, user_command, conversation_history)
    inputs = tokenizer(prompt, return_tensors="pt").to(device)

    with torch.no_grad():
        outputs = llm.generate(
            **inputs,
            max_new_tokens=150,
            temperature=0.1,
            top_p=0.9,
            repetition_penalty=1.15,
            do_sample=True,
            eos_token_id=tokenizer.eos_token_id,
        )

    # Decode only the newly generated tokens (exclude prompt tokens)
    generated_ids = outputs[0][inputs["input_ids"].shape[-1] :]
    response = tokenizer.decode(generated_ids, skip_special_tokens=True).strip()
    return _sanitize_llm_output(response)


def main():
    # Resolve which model to use
    model_id = _resolve_model_id()

    print("Initializing GemmaSec agent...")

    # Warn early if the model is too small
    _warn_if_small_model(model_id)

    # Initialize components
    memory_manager = MemoryManager()
    action_parser = ActionParser()
    planner = Planner()
    executor = Executor()
    logger = Logger()
    feedback = Feedback()

    # Initialize LLM with the resolved model
    llm, tokenizer, device = initialize_llm(model_id)
    print(f"Components initialized (model: {model_id}). Ready for interactive chat.")

    conversation_history = []

    # Chat interface
    while True:
        try:
            user_command = input("You: ").strip()
        except (EOFError, KeyboardInterrupt):
            print("\nGemmaSec agent: Goodbye!")
            break

        if not user_command:
            continue
        if user_command.lower() in ["exit", "quit"]:
            print("GemmaSec agent: Goodbye!")
            break

        # Log the user command
        logger.log(f"User command: {user_command}")

        # Interpret command using LLM with proper prompt separation
        llm_response = interpret_command(
            llm, tokenizer, device, user_command, conversation_history
        )
        logger.log(f"LLM raw response: {llm_response}")

        # Parse the LLM response into an actionable task
        try:
            parsed_action = action_parser.parse(llm_response)
            action_type = parsed_action.get("action_type", "")

            # Handle conversational responses directly
            if action_type == "conversation":
                message = parsed_action["parameters"].get("message", llm_response)
                print(f"GemmaSec agent: {message}")
                conversation_history.append({"role": "user", "content": user_command})
                conversation_history.append({"role": "assistant", "content": message})
                continue

            # For actionable tasks, go through planner → executor pipeline
            print(f"GemmaSec agent: Detected action '{action_type}'. Executing...")
            logger.log(f"Parsed action: {parsed_action}")

            plan = planner.create_plan(parsed_action)
            result = executor.execute(plan)

            # Provide feedback and log outcome
            fb = feedback.assess_task(parsed_action, result)
            logger.log(f"Execution result: {result}")
            logger.log(f"Feedback: {fb}")

            # Store in memory for context
            memory_manager.add_memory(
                user_command, {"action": parsed_action, "result": result}
            )

            # Update conversation history
            conversation_history.append({"role": "user", "content": user_command})
            conversation_history.append(
                {
                    "role": "assistant",
                    "content": f"Action '{action_type}' executed successfully.",
                }
            )

        except ValueError as e:
            # If parsing fails, treat raw LLM output as conversational response
            print(f"GemmaSec agent: {llm_response}")
            logger.log(f"Parse fallback (conversational): {e}")
            conversation_history.append({"role": "user", "content": user_command})
            conversation_history.append({"role": "assistant", "content": llm_response})
        except Exception as e:
            print(f"GemmaSec agent: Error during execution — {e}")
            logger.log(f"Execution error: {e}")


if __name__ == "__main__":
    main()
