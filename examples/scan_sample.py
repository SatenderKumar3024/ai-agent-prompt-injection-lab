from pathlib import Path

from prompt_injection_lab.cli import main

if __name__ == "__main__":
    sample = (
        Path(__file__).parents[1] / "src/prompt_injection_lab/samples/suspicious_tool_response.json"
    )
    raise SystemExit(main(["prompt", str(sample)]))
