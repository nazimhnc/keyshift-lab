"""Build a self-contained KeyShift application for the current operating system."""

import subprocess
import sys
import tempfile
from pathlib import Path

DESKTOP = Path(__file__).resolve().parent
ROOT = DESKTOP.parent


def main():
    if sys.platform not in {"darwin", "win32"}:
        raise SystemExit("Run this build on macOS or Windows.")
    windows = sys.platform == "win32"
    icon = DESKTOP / ("KeyShift.ico" if windows else "KeyShift.icns")
    with tempfile.TemporaryDirectory(prefix="keyshift-build-") as tmp:
        command = [
            sys.executable, "-m", "PyInstaller", "--name", "KeyShift", "--windowed",
            "--onefile" if windows else "--onedir", "--noconfirm", "--log-level", "WARN",
            "--paths", str(ROOT), "--icon", str(icon), "--distpath", str(ROOT / "dist"),
            "--workpath", str(Path(tmp) / "build"), "--specpath", tmp,
        ]
        if not windows:
            command.extend(["--osx-bundle-identifier", "local.keyshift.desktop"])
        for source, destination in (
            (DESKTOP / "interface.html", "."), (DESKTOP / "interface.js", "."),
            (ROOT / "results/results.csv", "results"), (ROOT / "results/run_info.json", "results"),
        ):
            command.extend(["--add-data", f"{source}:{destination}"])
        subprocess.run([*command, str(DESKTOP / "app.py")], cwd=ROOT, check=True)


if __name__ == "__main__":
    main()
