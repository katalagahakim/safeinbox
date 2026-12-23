"""Build the self-contained folder that goes to ClawHub: the plugin plus its Python side.

    python openclaw-plugin/bundle.py        writes openclaw-plugin/dist/
"""
import shutil
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
DIST = HERE / "dist"


def main() -> None:
    shutil.rmtree(DIST, ignore_errors=True)
    (DIST / "python").mkdir(parents=True)
    for name in ("index.js", "core.js", "openclaw.plugin.json", "package.json", "README.md", "openclaw.example.json5"):
        shutil.copy2(HERE / name, DIST / name)
    shutil.copy2(REPO / "LICENSE", DIST / "LICENSE")
    skip = shutil.ignore_patterns("__pycache__", "*.pyc", "*.egg-info")
    shutil.copytree(REPO / "src", DIST / "python" / "src", ignore=skip)
    shutil.copytree(REPO / "policies", DIST / "python" / "policies")
    print(f"Built {DIST} ({sum(p.is_file() for p in DIST.rglob('*'))} files)")


if __name__ == "__main__":
    main()
