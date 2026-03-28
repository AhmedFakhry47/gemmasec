import os
from huggingface_hub import snapshot_download

def main():
    model_id = "google/gemma-3-270m"

    script_dir = os.path.dirname(os.path.abspath(__file__))
    model_dir = os.path.abspath(os.path.join(script_dir, "../models/gemma3-270m"))
    os.makedirs(model_dir, exist_ok=True)
    print(f"Downloading model '{model_id}' to '{model_dir}'...")
    snapshot_download(
            repo_id=model_id,
            local_dir=model_dir,
            resume_download=True,
            max_workers=4,
            local_dir_use_symlinks=False,
    )
    print("Download Complete")

if __name__ == "__main__":
    main()

