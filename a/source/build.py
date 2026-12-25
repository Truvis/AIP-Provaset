"""Builds every page of this direction. themes.py first: it stops when a pair of colours fails."""
import subprocess, sys, os
H = os.path.dirname(os.path.abspath(__file__))
for f in "themes start findings finding cve machine logs activity board look_pages".split(): subprocess.run([sys.executable, "-B", f"{H}/{f}.py"], check=True, stdout=subprocess.DEVNULL)
print("built")
