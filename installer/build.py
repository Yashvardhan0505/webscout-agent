"""Build build/windows/WebScout-Setup.exe: WebScout with its own Python.

    python installer/build.py

Needs internet, pip and Inno Setup 6 (winget install JRSoftware.InnoSetup). Nothing here runs on the user's PC: everything is
installed into the folder now, so the finished installer works offline.
"""
from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
import sys
import urllib.request
import zipfile
from pathlib import Path

PYTHON = "3.13.17"
# from https://www.python.org/downloads/release/python-31317/ - update both together
SHA256 = "9e35319bffedab8b36ad44d8f377cb4f1733bcec257a0b6d04d94f01486ddb38"
URL = f"https://www.python.org/ftp/python/{PYTHON}/python-{PYTHON}-embed-amd64.zip"

REPO = Path(__file__).resolve().parent.parent
OUT = REPO / "build" / "windows"


def fetch_python() -> Path:
    archive = OUT / URL.rsplit("/", 1)[1]
    if not archive.exists():
        print(f"Downloading {URL}")
        with urllib.request.urlopen(URL, timeout=60) as response:
            data = response.read()
        archive.write_bytes(data)
    if hashlib.sha256(archive.read_bytes()).hexdigest() != SHA256:
        archive.unlink()
        raise SystemExit("The Python download does not match its published checksum. Deleted it.")
    return archive


def find_inno_setup() -> str:
    roots = [os.environ.get("LOCALAPPDATA", "") + r"\Programs",
             os.environ.get("ProgramFiles(x86)", ""), os.environ.get("ProgramFiles", "")]
    for root in roots:
        compiler = Path(root, "Inno Setup 6", "ISCC.exe")
        if compiler.is_file():
            return str(compiler)
    raise SystemExit("Inno Setup 6 is missing. Run: winget install JRSoftware.InnoSetup")


def pip(*args: str) -> None:
    subprocess.run([sys.executable, "-m", "pip", "--disable-pip-version-check", *args], check=True)


def drop_unused_qt(qt: Path) -> None:
    """Keep only what a plain window needs: Qt ships 180 MB more (QML, Designer, tools)."""
    parts = ("Core", "Gui", "Network", "Widgets")
    keep = {f"Qt6{p}.dll" for p in parts} | {f"Qt{p}.pyd" for p in parts}
    for item in list(qt.iterdir()):
        if item.is_dir():
            if item.name != "plugins":
                shutil.rmtree(item)
        elif item.name.startswith("Qt") or item.suffix in (".exe", ".pyi") or item.name == "opengl32sw.dll":
            if item.name not in keep:
                item.unlink()
    for plugin in (qt / "plugins").rglob("*.dll"):
        if plugin.name not in ("qwindows.dll", "qico.dll"):
            plugin.unlink()


def main() -> None:
    compiler = find_inno_setup()
    OUT.mkdir(parents=True, exist_ok=True)
    archive = fetch_python()
    app, wheels = OUT / "app", OUT / "wheel"
    for old in (app, wheels):
        shutil.rmtree(old, ignore_errors=True)

    python = app / "python"
    with zipfile.ZipFile(archive) as z:
        z.extractall(python)
    minor = "".join(PYTHON.split(".")[:2])
    # The ._pth file is this Python's whole import path: it ignores any other
    # Python on the PC, and only finds our packages because we list them here.
    (python / f"python{minor}._pth").write_text(
        f"python{minor}.zip\n.\nLib\\site-packages\n", encoding="utf-8")

    pip("wheel", "--quiet", "--no-deps", "--wheel-dir", str(wheels), str(REPO))
    wheel = next(wheels.glob("*.whl"))
    site = python / "Lib" / "site-packages"
    # bundle the window and both AI providers, so "Use AI" works with a Claude or an OpenAI
    # key out of the box (adds the two SDKs to the installer size)
    pip("install", "--quiet", "--target", str(site), "--only-binary=:all:", "--no-compile",
        "--platform", "win_amd64", "--python-version", PYTHON, f"{wheel}[desktop,live,openai]")
    shutil.rmtree(site / "bin", ignore_errors=True)  # launchers tied to the build PC's Python

    for tests in [p for p in site.rglob("tests") if p.is_dir()]:
        shutil.rmtree(tests, ignore_errors=True)  # the packages' own test suites: 65 MB
    drop_unused_qt(site / "PySide6")
    shutil.copytree(REPO / "installer" / "licenses", app / "licenses")
    # Compiled now, so the first start is quicker and the app never writes to its own folder.
    # unchecked: the installer may change file times, which would make Python recompile.
    subprocess.run([str(python / "python.exe"), "-m", "compileall", "-q", "-j", "0",
                    "--invalidation-mode", "unchecked-hash", "-s", str(app), str(site)], check=True)

    subprocess.run([str(python / "python.exe"), "-c",
                    "import sys; from PySide6.QtGui import QImage; "
                    "sys.exit(not QImage(sys.argv[1]).scaled(256, 256).save(sys.argv[2]))",
                    str(site / "webscout" / "icon.png"), str(app / "webscout.ico")], check=True)

    size = sum(f.stat().st_size for f in app.rglob("*") if f.is_file()) / 1e6
    print(f"Built {app} ({size:.0f} MB)")
    version = wheel.name.split("-")[1]
    subprocess.run([compiler, "/Qp", f"/DVersion={version}",
                    str(REPO / "installer" / "webscout.iss")], check=True)
    setup = OUT / "WebScout-Setup.exe"
    print(f"Built {setup} ({setup.stat().st_size / 1e6:.0f} MB)")


if __name__ == "__main__":
    main()
