#!/usr/bin/env python3
import subprocess, sys
cmd = [sys.executable, "-m", "PyInstaller", "--noconfirm", "--onefile", "--windowed",
       "--name", "puppy-api", "--collect-all", "apicore", "puppy_api.py"]
print("Running:", " ".join(cmd)); raise SystemExit(subprocess.call(cmd))
