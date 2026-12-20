"""Start CloudTrace from PyCharm or a terminal."""
from pathlib import Path
import subprocess
import sys


def main():
    root = Path(__file__).resolve().parent
    return subprocess.call(
        [sys.executable, "-m", "streamlit", "run", str(root / "app.py"),
         "--server.address", "127.0.0.1"],
        cwd=root,
    )


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        pass
