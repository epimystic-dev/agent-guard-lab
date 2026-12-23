"""A deploy script that says OK but writes the wrong file, run twice behind doneproof.

The first run is refused. Then the file name in the script is corrected, and
the second run is confirmed. Everything happens in a temporary folder. Exit
code 0 means that doneproof answered 2 and then 0, as it should.
"""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))    # works without installing

import doneproof  # noqa: E402

DEPLOY = """import json

with open("%s", "w") as f:
    json.dump({"server": {"port": 8080}}, f)
print("OK: port set to 8080")
"""


def put(folder: str, name: str, text: str) -> None:
    path = os.path.join(folder, name)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)


def guarded_deploy(folder: str) -> int:
    # Lets the example run from a checkout too, without installing the package.
    package_root = os.path.dirname(os.path.dirname(os.path.abspath(doneproof.__file__)))
    paths = [package_root] + [p for p in [os.environ.get("PYTHONPATH")] if p]
    env = dict(os.environ, PYTHONPATH=os.pathsep.join(paths))
    command = [sys.executable, "-m", "doneproof", "run", "--task", "set the port",
               "--json-becomes", "config.json", "server/port", "8080",
               "--folder-stays", "tests",
               "--", sys.executable, "deploy.py"]
    # doneproof sends what the script prints to stderr; here both go to one place.
    done = subprocess.run(command, cwd=folder, env=env, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, universal_newlines=True)
    print(done.stdout + "exit code %d\n" % done.returncode)
    return done.returncode


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="doneproof-example-") as folder:
        put(folder, "config.json", '{"server": {"port": 80}}\n')
        put(folder, "tests/test_app.py", "def test_port():\n    pass\n")
        put(folder, "deploy.py", DEPLOY % "config.local.json")
        first = guarded_deploy(folder)
        put(folder, "deploy.py", DEPLOY % "config.json")
        second = guarded_deploy(folder)
    return 0 if (first, second) == (2, 0) else 1


if __name__ == "__main__":
    raise SystemExit(main())
