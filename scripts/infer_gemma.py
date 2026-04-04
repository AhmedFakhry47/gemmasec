from pathlib import Path

import torch
from transformers import AutoModelForCausalLM, AutoTokenizer


def main():
    script_dir = Path(__file__).resolve().parent
    model_dir = (script_dir / "../models/gemma3-270m").resolve()
    print(f"Loading model from '{model_dir}'...")
    tokenizer = AutoTokenizer.from_pretrained(model_dir)
    model = AutoModelForCausalLM.from_pretrained(model_dir)
    model.eval()
    inputs = tokenizer("HEYO", return_tensors="pt")
    with torch.no_grad():
        outputs = model(**inputs)
        print(f"Inference complete. Output is {outputs.logits.element_size() * outputs.logits.nelement()} bytes")

        # Decode the logits to readable text
        decoded_output_ids = torch.topk(outputs.logits, k=1, dim=-1).indices[0]
        decoded_output = tokenizer.decode(decoded_output_ids, skip_special_tokens=True)
        print("Decoded output:", decoded_output)

    print("Inference complete. Output shape:", outputs.logits.shape)

if __name__ == "__main__":
    main()
