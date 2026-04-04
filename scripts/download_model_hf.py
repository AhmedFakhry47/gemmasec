from pathlib import Path

from huggingface_hub import snapshot_download


def main():
    model_id = "google/gemma-3-270m-it"

    script_dir = Path(__file__).resolve().parent
    model_dir = (script_dir / "../models/gemma-3-270m-it").resolve()
    model_dir.mkdir(parents=True, exist_ok=True)
    print(f"Downloading model '{model_id}' to '{model_dir}'...")
    snapshot_download(
            repo_id=model_id,
            local_dir=str(model_dir),
            resume_download=True,
            max_workers=4,
            local_dir_use_symlinks=False,
    )
    print("Download Complete")

if __name__ == "__main__":
    main()

