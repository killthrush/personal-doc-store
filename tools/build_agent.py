"""Build dist/docstore-agent.pyz: one self-contained file (pure Python, standard library only) for any device.

Contents: the `docstore.agent` package, the shared `docstore.policy` module, and a tiny package marker. Nothing else
is bundled, so the file runs anywhere Python 3.10+ is installed: `python docstore-agent.pyz --help`.
"""

import shutil
import sys
import tempfile
import zipapp
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src" / "docstore"
MAIN = "import sys\n\nfrom docstore.agent.cli import main\n\nsys.exit(main())\n"


def build(target: Path) -> Path:
    with tempfile.TemporaryDirectory() as staging:
        package = Path(staging) / "docstore"
        package.mkdir()
        (package / "__init__.py").write_text('"""docstore agent bundle."""\n')
        shutil.copy(SRC / "policy.py", package / "policy.py")
        shutil.copytree(SRC / "agent", package / "agent", ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        (Path(staging) / "__main__.py").write_text(MAIN)
        target.parent.mkdir(parents=True, exist_ok=True)
        zipapp.create_archive(staging, target, compressed=True)
    return target


if __name__ == "__main__":
    output = build(Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "dist" / "docstore-agent.pyz")
    print(f"built {output} ({output.stat().st_size / 1024:.0f} KB)")
