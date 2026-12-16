"""
Run: python3 -m pytest tests/test_sensitive_noise.py   (needs networkx, pyvis, python-igraph, pyyaml; no root)

Regression for self-noise in the graph: the paths below are the ones a real capture recorded as
"sensitive" OPENS (all from graphengine.py's own start-up) because path matching used the YAML's
task-description `keywords` ("token", "dotenv", ...) instead of only the path `match` patterns.
"""
import json
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest

nx = pytest.importorskip("networkx")
REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "src" / "user"))
from sensitive_paths import get_sensitive_paths_config  # noqa: E402

CFG = get_sensitive_paths_config()


def _flagged(path):
    return any(m in path for m in CFG.flat_matches()) and not CFG.is_ignored(path)


NOISE = [
    "/usr/lib/python3/dist-packages/python_dotenv-1.2.1.dist-info/entry_points.txt",
    "/usr/lib/python3/dist-packages/yaml/__pycache__/tokens.cpython-314.pyc",
    "/usr/lib/python3/dist-packages/asttokens/__pycache__/util.cpython-314.pyc",
    "/usr/lib/python3/dist-packages/asttokens",
    "/usr/lib/python3/dist-packages/pygments/__pycache__/token.cpython-314.pyc",
    "/usr/lib/python3.14/__pycache__/secrets.cpython-314.pyc",
    "/usr/lib/python3/dist-packages/parso/python/__pycache__/tokenize.cpython-314.pyc",
    "/usr/lib/python3/dist-packages/jedi/api/__pycache__/environment.cpython-314.pyc",
    "/usr/lib/python3/dist-packages/jinja2/__pycache__/environment.cpython-314.pyc",
]

REAL = [
    "/etc/shadow", "/etc/passwd", "/etc/sudoers.d/90-custom", "/home/u/.ssh/id_rsa",
    "/home/u/.gnupg/secring.gpg", "/home/u/project/.env", "/home/u/.git-credentials",
    "/home/u/.aws/credentials", "/home/u/.kube/config", "/home/u/.docker/config.json",
    "/home/u/.npmrc", "/home/u/.bash_history", "/proc/1234/environ", "/root/notes.txt",
]


@pytest.mark.parametrize("path", NOISE)
def test_python_library_noise_is_not_flagged(path):
    assert not _flagged(path)


@pytest.mark.parametrize("path", REAL)
def test_real_secrets_are_still_flagged(path):
    assert _flagged(path)


def test_flat_matches_excludes_task_description_keywords():
    m = CFG.flat_matches()
    assert ".ssh/" in m and "/etc/shadow" in m
    assert not {"token", "ssh", "dotenv", "secret", "gpg"} & set(m)


def test_engine_skips_own_pid_and_own_output_dir(tmp_path):
    pytest.importorskip("pyvis"); pytest.importorskip("igraph")
    shutil.copytree(REPO / "src" / "user", tmp_path / "src" / "user",
                    ignore=shutil.ignore_patterns("__pycache__", "*.skel.h"))
    shutil.copytree(REPO / "config", tmp_path / "config")
    proc = subprocess.Popen([sys.executable, str(tmp_path / "src" / "user" / "graphengine.py")],
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    assert "Active" in proc.stdout.readline()

    def op(pid, path):
        return {"type_id": 4, "event": "OPEN", "pid": pid, "ppid": 1, "uid": 0, "gid": 0, "comm": "x",
                "target": path, "assigned_fd": 3, "intent": None,
                "timestamp_ns": 10, "start_time_ns": 1000 + pid}

    own = proc.pid                                                           # the engine's own PID
    events = [
        op(own, "/home/u/.ssh/id_rsa"),                                      # engine itself -> skipped
        op(200, str(tmp_path / "output" / "node_count_history.json")),       # K-Guard's own output -> skipped
        op(200, "/usr/lib/python3/__pycache__/environment.cpython-314.pyc"), # ignore_paths -> skipped
        op(200, "/usr/lib/python3/dist-packages/asttokens/util.py"),         # not a pattern -> skipped
        op(300, "/etc/shadow"),                                              # real -> recorded
    ]
    for e in events:
        proc.stdin.write(json.dumps(e) + "\n")
    proc.stdin.flush(); time.sleep(0.7)
    proc.send_signal(signal.SIGINT); proc.communicate(timeout=30)
    G = nx.read_gexf(tmp_path / "output" / "system_behavior_graph.gexf")
    files = {n for n, d in G.nodes(data=True) if d.get("type") == "file_data"}
    assert files == {"/etc/shadow"}
