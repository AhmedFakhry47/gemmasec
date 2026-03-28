import os 
import torch
from transformers import AutoModelForCausalLM, AutoTokenizer


def main():
    script_dir = os.path.dirname(os.path.abspath(__file__))
    model_dir = os.path.abspath(os.path.join(script_dir, "../models/gemma3-270m"))
    print(f"Loading model from '{model_dir}'...")
    tokenizer = AutoTokenizer.from_pretrained(model_dir)
    model = AutoModelForCausalLM.from_pretrained(model_dir)
    model.eval()
    inputs = tokenizer("HEYO", return_tensors="pt")
    with torch.no_grad():
        outputs = model(**inputs)
        print("Inference complete. Output is {} bytes".format(outputs.logits.element_size() * outputs.logits.nelement()))
        
    print("Inference complete. Output shape:", outputs.logits.shape)

if __name__ == "__main__":
    main()
