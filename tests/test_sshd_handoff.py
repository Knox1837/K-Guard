"""
Run: python3 -m pytest tests/test_sshd_handoff.py
(needs networkx, pyvis, python-igraph, flask-socketio; no root / eBPF. The HIGH/MEDIUM checks also need the trained
model and are skipped without it.)

Every ssh login used to raise CRITICAL_REVERSE_SHELL_FD_REDIRECT, because sshd puts the client's socket on stdio
before it execs sshd-session / sshd-auth. src/user/sshd_handoff.py takes the label back for exactly that handoff.
These tests pin both sides: real logins come out clean, everything that only resembles one stays labelled.

Every case runs through both engines, graphengine.py and graphengine_live.py, reading JSON lines on stdin as in
production. tests/fixtures/*.jsonl are the relevant processes' events (without file opens) from three real captures.
"""
import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

nx = pytest.importorskip("networkx")
pytest.importorskip("pyvis")
pytest.importorskip("igraph")
pytest.importorskip("flask_socketio")

REPO = Path(__file__).resolve().parents[1]
FIXTURES = Path(__file__).resolve().parent / "fixtures"
for p in (REPO, REPO / "src" / "user"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))
from sshd_handoff import SshdHandoff  # noqa: E402

MODEL_PATH = REPO / "ml" / "models" / "baseline_model.joblib"
LABEL = "CRITICAL_REVERSE_SHELL_FD_REDIRECT"
SESSION = "/usr/lib/openssh/sshd-session"
AUTH = "/usr/lib/openssh/sshd-auth"

# graphengine.py saves its graph on Ctrl-C, so end its input with one. graphengine_live.py never saves: dump its
# graph here, plus the last state of each node that a browser would have received.
DRIVERS = {
    "graphengine": """
import runpy, sys
sys.path.insert(0, sys.argv[1])
def lines():
    yield from sys.__stdin__
    raise KeyboardInterrupt
sys.stdin = lines()
runpy.run_path(sys.argv[1] + "/graphengine.py", run_name="__main__")
""",
    "graphengine_live": """
import json, sys
sys.path.insert(0, sys.argv[1])
import networkx as nx
import graphengine_live as engine
client = engine.socketio.test_client(engine.app)
engine.stdin_reader()
engine.flush_pending_updates(force=True)
nx.write_gexf(engine.G, sys.argv[2])
shown = {}
for msg in client.get_received():
    if msg["name"] == "graph_update":
        for node in msg["args"][0]["nodes_added"] + msg["args"][0]["nodes_updated"]:
            shown[node["id"]] = node["data"]
json.dump(shown, open(sys.argv[2] + ".shown.json", "w"))
""",
}


def run_engine(tmp_path, engine, events):
    """Run events through a throw-away copy of the engine. Returns (graph, last state sent to browsers or None)."""
    src = tmp_path / "src" / "user"
    shutil.copytree(REPO / "src" / "user", src, ignore=shutil.ignore_patterns("__pycache__", "*.skel.h"))
    shutil.copytree(REPO / "config", tmp_path / "config")
    out = tmp_path / "output" / "system_behavior_graph.gexf"
    out.parent.mkdir()
    proc = subprocess.run([sys.executable, "-c", DRIVERS[engine], str(src), str(out)], capture_output=True, text=True,
                          input="".join(json.dumps(e) + "\n" for e in events), timeout=120)
    assert proc.returncode == 0 and "[ERROR]" not in proc.stdout, proc.stdout + proc.stderr
    shown = Path(str(out) + ".shown.json")
    return nx.read_gexf(out), json.loads(shown.read_text()) if shown.exists() else None


class Events:
    """Builds monitor events. pids are offset by `base`, so many cases can share one graph without touching."""

    def __init__(self, base):
        self.base, self.ts, self.events = base, 10**12 + base * 10**9, []

    def node(self, pid):
        return f"({self.base + pid}, {(self.base + pid) * 1000})"

    def nodes(self):
        return {f"({ev['pid']}, {ev['start_time_ns']})" for ev in self.events}

    def add(self, type_id, pid, ppid, comm, **fields):
        self.ts += 10**6
        pid += self.base
        self.events.append({"type_id": type_id, "pid": pid, "ppid": self.base + ppid, "comm": comm,
                            "timestamp_ns": self.ts, "start_time_ns": pid * 1000, **fields})

    def fork(self, pid, ppid, child, comm="sshd"):
        child += self.base
        self.add(2, pid, ppid, comm, child_pid=child, child_start_time_ns=child * 1000)

    def exec(self, pid, ppid, target, uid=0, comm="sshd"):
        self.add(1, pid, ppid, comm, uid=uid, gid=uid, target=target)

    def accept(self, pid, peer, port=22, comm="sshd"):
        self.add(7, pid, 1, comm, src_ip="192.168.1.10", src_port=port, remote_ip=peer[0], remote_port=peer[1])

    def connect(self, pid, ppid, dest, comm="sshd"):
        self.add(5, pid, ppid, comm, dest_ip=dest[0], dest_port=dest[1])

    def redirect(self, pid, ppid, peer, port=22, comm="sshd", fds=(0, 1)):
        for fd in fds:
            self.add(8, pid, ppid, comm, redirected_fd=fd, socket_fd=8, src_ip="192.168.1.10", src_port=port,
                     dest_ip=peer[0], dest_port=peer[1])

    def creds(self, pid, ppid, old, new, comm="sshd-session"):
        self.add(9, pid, ppid, comm, old_uid=old, new_uid=new)

    def file_deny(self, pid, ppid, comm="sshd"):
        self.add(19, pid, ppid, comm, target="/etc/shadow", action="deny", pattern_mask=1)

    def session(self, listener, pid, peer, port=22):
        """sshd accepts, forks, and the child becomes sshd-session."""
        self.accept(listener, peer, port)
        self.fork(listener, 1, pid)
        self.redirect(pid, listener, peer, port)
        self.exec(pid, listener, SESSION)

    def auth(self, session, listener, pid, peer, port=22, path=AUTH):
        self.fork(session, listener, pid, "sshd-session")
        self.redirect(pid, session, peer, port, "sshd-session")
        self.exec(pid, session, path, comm="sshd-session")

    def login(self, listener, pid, peer, port=22):
        """A whole login: session process pid, auth process pid + 1, the user's shell pid + 2."""
        self.session(listener, pid, peer, port)
        self.auth(pid, listener, pid + 1, peer, port)
        self.creds(pid, listener, 0, 1000)
        self.creds(pid, listener, 1000, 0)
        self.fork(pid, listener, pid + 2, "sshd-session")
        self.exec(pid + 2, pid, "/usr/bin/zsh", 1000, "sshd-session")


LAN = ("192.168.1.50", 51000)
LAN2 = ("192.168.1.51", 51001)
IPV6 = ("127.0.0.6", 44942)         # how the monitor reports an accepted IPv6 connection
ATTACKER = ("203.0.113.9", 4444)

CASES = {}      # name -> (function filling Events, pids that must be labelled)


def case(*labelled):
    def register(fn):
        CASES[fn.__name__] = (fn, labelled)
        return fn
    return register


# ---- must come out clean

@case()
def ipv4_login(e):
    e.login(900, 1000, LAN)


@case()
def ipv6_login(e):
    e.login(900, 1000, IPV6)


@case()
def overlapping_logins(e):
    e.accept(900, LAN)
    e.accept(900, LAN2)
    e.fork(900, 1, 1000)
    e.fork(900, 1, 1100)
    e.redirect(1100, 900, LAN2)
    e.redirect(1000, 900, LAN)
    e.exec(1000, 900, SESSION)
    e.exec(1100, 900, SESSION)
    e.auth(1100, 900, 1101, LAN2)
    e.auth(1000, 900, 1001, LAN)


@case()
def sudo_over_ssh(e):
    e.login(900, 1000, LAN)
    e.fork(1002, 1000, 1010, "zsh")
    e.exec(1010, 1002, "/usr/bin/sudo", 1000, "zsh")
    e.creds(1010, 1002, 1000, 0, "sudo")
    e.fork(1010, 1002, 1011, "sudo")
    e.exec(1011, 1010, "/usr/bin/apt", 0, "sudo")


# ---- must stay labelled

@case(1200)
def outbound_ipv6_reverse_shell(e):
    e.exec(1200, 1, "/usr/bin/python3", 1000, "zsh")
    e.connect(1200, 1, ("0.0.0.0", 4444), "python3")
    e.redirect(1200, 1, ("127.0.0.6", 4444), 50000, "python3", (0, 1, 2))
    e.exec(1200, 1, "/bin/sh", 1000, "python3")


@case(1200)
def comm_renamed_to_sshd(e):
    e.exec(1200, 1, "/tmp/x", 1000, "zsh")
    e.connect(1200, 1, ATTACKER)
    e.redirect(1200, 1, ATTACKER, 50000)
    e.exec(1200, 1, "/bin/sh", 1000)


@case(1000)
def fake_sshd_session_path(e):
    e.accept(900, LAN)
    e.fork(900, 1, 1000)
    e.redirect(1000, 900, LAN)
    e.exec(1000, 900, "/tmp/sshd-session")


@case(1200)
def user_connects_out_then_execs_real_sshd_session(e):
    e.fork(800, 1, 1200, "x")
    e.connect(1200, 800, ATTACKER, "x")
    e.redirect(1200, 800, ATTACKER, 50000, "x")
    e.exec(1200, 800, SESSION, 1000, "x")


@case(1200)
def root_connects_out_from_port_22_then_execs_real_sshd_session(e):
    e.fork(800, 1, 1200, "x")
    e.connect(1200, 800, ATTACKER)
    e.redirect(1200, 800, ATTACKER, 22)
    e.exec(1200, 800, SESSION)


@case(1200)
def non_root_accepts_on_22_then_execs_real_sshd_session(e):
    e.accept(800, LAN, comm="x")
    e.fork(800, 1, 1200, "x")
    e.redirect(1200, 800, LAN, comm="x")
    e.exec(1200, 800, SESSION, 1000, "x")


@case(1200)
def root_bind_shell_on_4444(e):
    e.accept(800, LAN, 4444, "nc")
    e.fork(800, 1, 1200, "nc")
    e.redirect(1200, 800, LAN, 4444, "nc", (0, 1, 2))
    e.exec(1200, 800, "/bin/sh", comm="nc")


@case(1200)
def root_bind_shell_on_22(e):
    e.accept(800, LAN)
    e.fork(800, 1, 1200)
    e.redirect(1200, 800, LAN)
    e.exec(1200, 800, "/bin/sh")


@case(1000)
def redirect_is_not_the_accepted_connection(e):
    e.accept(900, LAN)
    e.fork(900, 1, 1000)
    e.redirect(1000, 900, ATTACKER)
    e.exec(1000, 900, SESSION)


@case(1000)
def second_socket_mixed_in(e):
    e.accept(900, LAN)
    e.fork(900, 1, 1000)
    e.redirect(1000, 900, LAN)
    e.redirect(1000, 900, ATTACKER, 50000, fds=(2,))
    e.exec(1000, 900, SESSION)


@case(1000)
def forked_child_never_execs(e):
    e.accept(900, LAN)
    e.fork(900, 1, 1000)
    e.redirect(1000, 900, LAN)


@case(1000)
def cleared_session_redirects_again(e):
    e.login(900, 1000, LAN)         # by now the session process is labelled PRIVILEGE_ESCALATION
    e.redirect(1000, 900, ATTACKER, 50000, "sshd-session")


@case(1000)
def cleared_session_execs_a_shell(e):
    e.session(900, 1000, LAN)
    e.exec(1000, 900, "/bin/sh", comm="sshd-session")


@case(1001)
def auth_child_execs_a_shell(e):
    e.session(900, 1000, LAN)
    e.auth(1000, 900, 1001, LAN, path="/bin/sh")


@case(1201)
def sshd_auth_under_uncleared_parent(e):
    e.auth(1200, 1, 1201, LAN)


@case(1010)
def reverse_shell_inside_ssh_session(e):
    e.login(900, 1000, LAN)
    e.fork(1002, 1000, 1010, "zsh")
    e.exec(1010, 1002, "/usr/bin/python3", 1000, "zsh")
    e.connect(1010, 1002, ATTACKER, "python3")
    e.redirect(1010, 1002, ATTACKER, 50000, "python3", (0, 1, 2))


# ---- beyond the investigation's 20 cases

@case(1000, 1001)
def sshd_on_another_port(e):
    e.login(900, 1000, LAN, 2222)


@case(1200)
def accepted_connection_is_used_only_once(e):
    e.session(900, 1000, LAN)
    e.fork(900, 1, 1200)
    e.redirect(1200, 900, LAN)
    e.exec(1200, 900, SESSION)


@case(1000)
def not_the_first_exec(e):
    e.accept(900, LAN)
    e.fork(900, 1, 1000)
    e.exec(1000, 900, "/tmp/x")
    e.redirect(1000, 900, LAN)
    e.exec(1000, 900, SESSION)


@case(1000)
def cleared_session_execs_a_shell_after_login(e):
    e.login(900, 1000, LAN)
    e.exec(1000, 900, "/bin/sh", comm="sshd-session")


@case(1200)
def redirect_after_privilege_escalation(e):
    """PRIVILEGE_ESCALATION is only MEDIUM, so it must not keep the reverse-shell label out."""
    e.exec(1200, 1, "/usr/bin/pkexec", 1000, "zsh")
    e.creds(1200, 1, 1000, 0, "pkexec")
    e.redirect(1200, 1, ATTACKER, 50000, "bash", (0, 1, 2))


@case(1000)
def handoff_by_a_process_that_escalated(e):
    e.accept(900, LAN)
    e.fork(900, 1, 1000)
    e.creds(1000, 900, 1000, 0)
    e.redirect(1000, 900, LAN)
    e.exec(1000, 900, SESSION)


@case(1000)
def same_client_port_but_not_the_sshd_socket(e):
    e.accept(900, LAN)
    e.fork(900, 1, 1000)
    e.redirect(1000, 900, LAN, 2222)
    e.exec(1000, 900, SESSION)


@case(1000, 1001)
def auth_after_the_session_redirected_again(e):
    e.session(900, 1000, LAN)
    e.redirect(1000, 900, ATTACKER, 50000, "sshd-session")
    e.auth(1000, 900, 1001, LAN)


ENGINES = list(DRIVERS)


@pytest.fixture(scope="module", params=ENGINES)
def all_cases(request, tmp_path_factory):
    """All cases in one graph per engine: {name: (Events, labelled pids)}, graph, state sent to browsers."""
    built, events = {}, []
    for i, (name, (fill, labelled)) in enumerate(CASES.items(), 1):
        e = Events(i * 10_000)
        fill(e)
        built[name] = (e, labelled)
        events += e.events
    G, shown = run_engine(tmp_path_factory.mktemp("cases"), request.param, events)
    return built, G, shown


@pytest.fixture(scope="module")
def analyze():
    pytest.importorskip("sklearn")
    pytest.importorskip("joblib")
    if not MODEL_PATH.exists():
        pytest.skip(f"no trained model at {MODEL_PATH}; run `python3 -m ml.train` first")
    from ml import detector
    model = detector.load_model(MODEL_PATH)
    return lambda G: detector.analyze(G, model=model)


@pytest.mark.parametrize("name", CASES)
def test_label(all_cases, name):
    built, G, _ = all_cases
    e, labelled = built[name]
    own = e.nodes()
    assert {n for n in own if G.nodes[n].get("security_label") == LABEL} == {e.node(p) for p in labelled}
    assert {n for n in own if G.nodes[n].get("has_fd_redirect")} == {e.node(p) for p in labelled}


@pytest.mark.parametrize("name", CASES)
def test_alert_tier(all_cases, analyze, name):
    built, G, _ = all_cases
    e, labelled = built[name]
    own = e.nodes()
    high = {str(h.node) for h in analyze(G).high} & own
    assert high >= {e.node(p) for p in labelled}
    if not labelled:
        assert not high


def test_score_follows_the_label(all_cases):
    built, G, _ = all_cases

    def score(name, pid):
        return G.nodes[built[name][0].node(pid)].get("security_score")

    assert score("ipv4_login", 1001) == 0                           # both redirects' +50 undone
    assert score("ipv4_login", 1000) == 30                          # only the uid change is left
    assert score("cleared_session_execs_a_shell", 1000) == 100      # put back
    assert score("cleared_session_redirects_again", 1000) == 130    # uid change + the two new redirects
    assert score("root_bind_shell_on_4444", 1200) == 150            # never cleared


def test_browser_sees_the_label_removed(all_cases):
    built, _, shown = all_cases
    if shown is None:
        pytest.skip("graphengine.py has no live clients")
    auth = shown[built["ipv4_login"][0].node(1001)]
    assert "has_fd_redirect" not in auth and "security_label" not in auth and auth["security_score"] == 0
    assert shown[built["root_bind_shell_on_22"][0].node(1200)]["security_label"] == LABEL
    assert shown[built["cleared_session_execs_a_shell"][0].node(1000)]["security_label"] == LABEL


@pytest.mark.parametrize("engine", ENGINES)
def test_other_label_is_kept_and_never_cleared(tmp_path, engine):
    e = Events(0)
    e.accept(900, LAN)
    e.fork(900, 1, 1000)
    e.file_deny(1000, 900)          # INTENT_VIOLATION
    e.redirect(1000, 900, LAN)
    e.exec(1000, 900, SESSION)
    G, _ = run_engine(tmp_path, engine, e.events)
    node = G.nodes[e.node(1000)]
    assert node["security_label"] == "INTENT_VIOLATION"
    assert node["has_fd_redirect"] and node["security_score"] == 40 + 100


@pytest.mark.parametrize("engine", ENGINES)
@pytest.mark.parametrize("capture,labelled", [("ssh_logins", 0), ("revsh_dup2", 1), ("revshell_devtcp", 1)])
def test_real_capture(tmp_path, analyze, engine, capture, labelled):
    events = [json.loads(line) for line in (FIXTURES / f"{capture}.jsonl").read_text().splitlines()]
    redirected = {f"({e['pid']}, {e['start_time_ns']})" for e in events if e["type_id"] == 8}
    assert len(redirected) == (14 if capture == "ssh_logins" else 1)       # 7 logins x (session + auth)

    G, _ = run_engine(tmp_path, engine, events)
    assert sum(d.get("security_label") == LABEL for _, d in G.nodes(data=True)) == labelled
    result = analyze(G)
    assert {str(h.node) for h in result.high} == (redirected if labelled else set())
    if capture == "ssh_logins":
        # sshd-session goes 0 -> 1000 -> 0 on each login. Only graphengine.py turns that into a label.
        medium = [m.security_label for m in result.medium]
        assert medium == (["PRIVILEGE_ESCALATION"] * 7 if engine == "graphengine" else [])


def test_forget_drops_all_state():
    G = nx.DiGraph()
    handoff = SshdHandoff(G)
    G.add_edge("listener", "session", relation="FORKED")
    conn = {"dest_ip": LAN[0], "dest_port": LAN[1], "src_port": 22}
    handoff.on_accept("listener", {"remote_ip": LAN[0], "remote_port": LAN[1], "src_port": 22})
    handoff.on_redirect("session", conn)
    assert handoff.on_exec("session", {"uid": 0, "target": SESSION})
    handoff.on_redirect("listener", conn)
    for node in ("listener", "session"):
        handoff.forget(node)
    assert not (handoff._accepted or handoff._redirects or handoff._execed or handoff._cleared)
