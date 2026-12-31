"""
Checks the scoreboard in ml/evaluate.py on small synthetic captures: how clean sessions are counted
and how an attack process is classified (self / ancestor / descendant / missed / not identified).

Run: python3 -m pytest tests/test_evaluate.py
(needs networkx, scikit-learn==1.9.0, joblib and ml/models/baseline_model.joblib. No root required.)
"""
import json
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

nx = pytest.importorskip("networkx")
pytest.importorskip("sklearn")
pytest.importorskip("joblib")

from ml import detector, evaluate  # noqa: E402

if not detector.MODEL_PATH.exists():
    pytest.skip(f"no trained model at {detector.MODEL_PATH}; run `python3 -m ml.train` first",
                allow_module_level=True)

S = 1_000_000_000
SECRET = "/home/u/.ssh/id_rsa"


def _proc(G, name, comm="python3", **attrs):
    G.add_node(name, type="process", comm=comm, **attrs)
    return name


def _connect(G, proc, port, ts, ip="127.0.0.1"):
    target = f"{ip}:{port}"
    G.add_node(target, type="network_socket", ip=ip, port=port)
    G.add_edge(proc, target, relation="CONNECTED_TO", dest_port=port, timestamp=ts)


def _attack_graph() -> "nx.DiGraph":
    G = nx.DiGraph()
    G.add_node(SECRET, type="file_data")

    # self: reads a secret, then connects to the loopback listener (rule 1).
    me = _proc(G, "self")
    G.add_edge(me, SECRET, relation="OPENS", fd=3, timestamp=1 * S)
    _connect(G, me, 4444, 2 * S)

    # ancestor: the connecting process is clean, the process that forked it carries a kernel label.
    parent = _proc(G, "labelled-parent", comm="sh", security_label="CRITICAL_REVERSE_SHELL_FD_REDIRECT")
    G.add_edge(parent, _proc(G, "via-ancestor"), relation="FORKED", timestamp=1 * S)
    _connect(G, "via-ancestor", 4445, 2 * S)

    # descendant: the connecting process is clean, a grandchild carries a kernel label.
    top = _proc(G, "via-descendant")
    _connect(G, top, 4446, 1 * S)
    G.add_edge(top, _proc(G, "mid"), relation="FORKED", timestamp=2 * S)
    G.add_edge("mid", _proc(G, "labelled-grandchild", comm="sh", security_label="INTENT_VIOLATION"),
               relation="FORKED", timestamp=3 * S)

    # missed: connects to the listener, nothing in its lineage is HIGH.
    _connect(G, _proc(G, "missed"), 4447, 1 * S)

    # not an attack process: loopback on a well-known port, and a remote address.
    _connect(G, _proc(G, "local-https"), 443, 1 * S)
    _connect(G, _proc(G, "remote"), 4444, 1 * S, ip="203.0.113.77")
    return G


@pytest.fixture(scope="module")
def model():
    return detector.load_model()


def _write(tmp_path, name, G):
    path = tmp_path / name
    nx.write_gexf(G, path)
    return path


def test_attack_process_classification(tmp_path, model):
    result = evaluate.evaluate_attack(_write(tmp_path, "a.gexf", _attack_graph()), model)
    by_node = {a["node"]: a for a in result["attack_processes"]}

    assert set(by_node) == {"self", "via-ancestor", "via-descendant", "missed"}
    assert (by_node["self"]["via"], by_node["self"]["high_reason"]) == ("self", "rule1")
    assert (by_node["via-ancestor"]["via"], by_node["via-ancestor"]["high_node"]) == ("ancestor", "labelled-parent")
    assert by_node["via-ancestor"]["nested_under"] == "labelled-parent"
    assert (by_node["via-descendant"]["via"], by_node["via-descendant"]["high_node"]) == (
        "descendant", "labelled-grandchild")
    assert (by_node["missed"]["via"], by_node["missed"]["detected"]) == ("missed", False)
    assert by_node["missed"]["high_node"] is None

    assert (result["n_attack_processes"], result["n_detected"], result["detected"]) == (4, 3, False)
    assert result["high_blocks"] == 3 and result["other_high_blocks"] == 0


def test_explicit_sink_adds_to_the_loopback_default(tmp_path, model):
    path = _write(tmp_path, "a.gexf", _attack_graph())
    result = evaluate.evaluate_attack(path, model, frozenset({"203.0.113.77:4444"}))
    by_node = {a["node"]: a for a in result["attack_processes"]}
    assert set(by_node) == {"self", "via-ancestor", "via-descendant", "missed", "remote"}
    assert by_node["remote"]["sinks"] == ["203.0.113.77:4444"] and by_node["remote"]["detected"] is False
    assert (result["n_attack_processes"], result["n_detected"], result["detected"]) == (5, 3, False)
    assert result["other_high_blocks"] == 0


def test_capture_without_an_identifiable_attack_is_not_scored(tmp_path, model):
    G = nx.DiGraph()
    _proc(G, "kl", comm="sh", security_label="CRITICAL_REVERSE_SHELL_FD_REDIRECT")
    result = evaluate.evaluate_attack(_write(tmp_path, "a.gexf", G), model)
    assert result["attack_processes"] == [] and result["detected"] is None
    assert result["high_blocks"] == 1


def test_run_evaluation_counts_blocks_not_nested_descendants(tmp_path, model):
    clean_dir, attack_dir = tmp_path / "clean", tmp_path / "attacks"
    clean_dir.mkdir()
    attack_dir.mkdir()

    G = nx.DiGraph()
    G.add_node(SECRET, type="file_data")
    fp = _proc(G, "fp", comm="apt")
    G.add_edge(fp, SECRET, relation="OPENS", fd=3, timestamp=1 * S)
    _connect(G, fp, 443, 2 * S, ip="203.0.113.77")
    for k in range(3):
        G.add_edge(fp, _proc(G, f"kid-{k}"), relation="FORKED", timestamp=3 * S)
    _proc(G, "labelled", comm="sh", security_label="INTENT_VIOLATION")
    _proc(G, "sudo", comm="sudo", security_label="PRIVILEGE_ESCALATION")     # MEDIUM, not a HIGH block
    _proc(G, "quiet", comm="bash")
    _write(clean_dir, "s1.gexf", G)
    _write(attack_dir, "a1.gexf", _attack_graph())

    report = evaluate.run_evaluation(clean_dir, attack_dir)
    session = report["clean"][0]
    assert session["high_blocks"] == 2 and session["nested_descendants"] == 3
    assert session["high_by_reason"] == {"kernel_label": 1, "rule1": 1}
    assert session["high_by_comm"] == {"apt": 1, "sh": 1}
    assert session["high_by_reason_and_comm"] == {"kernel_label:sh": 1, "rule1:apt": 1}
    assert session["medium_flags"] == 1 and session["medium_by_comm"] == {"sudo": 1}

    s = report["summary"]
    assert (s["clean_sessions"], s["clean_high_blocks"], s["clean_nested_descendants"]) == (1, 2, 3)
    assert s["clean_medium_flags"] == 1
    assert (s["attack_processes"], s["attack_processes_detected"]) == (4, 3)
    assert (s["attack_captures_scored"], s["attack_captures_detected"]) == (1, 0)

    json.dumps(report)                                   # JSON-safe
    table = evaluate.render_table(report)
    assert "s1.gexf" in table and "MISSED" in table and "3/4" in table


def test_privilege_escalation_only_label_is_medium(capsys):
    G = nx.DiGraph()
    G.add_node(SECRET, type="file_data")

    # Label only: MEDIUM, and its child is neither an alert nor a nested descendant.
    sudo = _proc(G, "sudo", comm="sudo", security_label="PRIVILEGE_ESCALATION", last_uid_change="1000->0")
    G.add_edge(sudo, _proc(G, "sudo-kid", comm="apt"), relation="FORKED", timestamp=2 * S)

    # Label AND rule 1 on the same process: HIGH, seeds inheritance as before.
    both = _proc(G, "both", security_label="PRIVILEGE_ESCALATION")
    G.add_edge(both, SECRET, relation="OPENS", fd=3, timestamp=2 * S)
    _connect(G, both, 443, 3 * S, ip="203.0.113.77")
    G.add_edge(both, _proc(G, "both-kid"), relation="FORKED", timestamp=4 * S)

    # Reverse-shell label stays HIGH; a privilege-escalating child is nested under it, not listed as MEDIUM.
    kl = _proc(G, "kl", comm="sh", security_label="CRITICAL_REVERSE_SHELL_FD_REDIRECT")
    G.add_edge(kl, _proc(G, "kl-sudo", comm="sudo", security_label="PRIVILEGE_ESCALATION"),
               relation="FORKED", timestamp=2 * S)
    _proc(G, "intent", security_label="INTENT_VIOLATION")

    analysis = detector.analyze(G)
    high = {h.node: h for h in analysis.high}
    assert {n: h.reason for n, h in high.items()} == {
        "both": "rule1", "kl": "kernel_label", "intent": "kernel_label"}
    assert [(m.node, m.security_label, m.uid_change) for m in analysis.medium] == [
        ("sudo", "PRIVILEGE_ESCALATION", "1000->0")]
    assert [d.node for d in high["both"].descendants] == ["both-kid"]
    assert [d.node for d in high["kl"].descendants] == ["kl-sudo"]
    assert high["kl"].descendants[0].critical == ["KERNEL VERDICT: PRIVILEGE_ESCALATION"]
    assert all(d.node != "sudo-kid" for h in analysis.high for d in h.descendants)   # MEDIUM seeds nothing
    assert [m["node"] for m in analysis.to_dict()["medium"]] == ["sudo"]

    capsys.readouterr()
    detector.run_detection(G)
    out = capsys.readouterr().out
    assert "[ANOMALY DETECTED] Process: sudo " not in out
    assert ("\nMEDIUM (1): ELEVATED PRIVILEGES (no other signal) — worth a glance\n"
            "   - sudo comm='sudo' KERNEL VERDICT: PRIVILEGE_ESCALATION (last uid change 1000->0)\n") in out
    assert "Mean Time To Root Cause across 3 alert(s)" in out


def test_privilege_escalation_with_a_network_lineage_is_high(model, capsys):
    G = nx.DiGraph()

    # Network-spawned shell: the connecting process forks sh, which forks sudo (script/privesc_after_network_shell.py).
    net = _proc(G, "net")
    _connect(G, net, 6000, 1 * S)
    G.add_edge(net, _proc(G, "net-sh", comm="sh"), relation="FORKED", timestamp=2 * S)
    G.add_edge("net-sh", _proc(G, "net-sudo", comm="sudo", security_label="PRIVILEGE_ESCALATION"),
               relation="FORKED", timestamp=3 * S)
    G.add_edge("net-sudo", _proc(G, "net-sudo-kid", comm="true"), relation="FORKED", timestamp=4 * S)

    # The escalating process made the connection itself.
    _connect(G, _proc(G, "own", security_label="PRIVILEGE_ESCALATION"), 6001, 1 * S)

    # sudo typed into a terminal: nothing in its lineage connected out.
    G.add_edge(_proc(G, "term", comm="zsh"), _proc(G, "term-sudo", comm="sudo", security_label="PRIVILEGE_ESCALATION"),
               relation="FORKED", timestamp=1 * S)

    # The only connection in the lineage was made by an allowlisted binary.
    for name, binary in (("fw", "/usr/bin/fwupdmgr"), ("fake-fw", "/tmp/fwupdmgr")):
        _proc(G, name, comm="fwupdmgr", security_label="PRIVILEGE_ESCALATION")
        G.add_node(binary, type="file_binary")
        G.add_edge(name, binary, relation="EXECUTES", timestamp=1 * S)
        _connect(G, name, 443, 2 * S, ip="203.0.113.77")

    analysis = detector.analyze(G, model=model)
    high = {h.node: h for h in analysis.high}
    assert {n: h.reason for n, h in high.items()} == {
        "net-sudo": "privesc_network", "own": "privesc_network", "fake-fw": "privesc_network"}
    assert high["net-sudo"].rule_text == "privilege escalation after its ancestor net made an outbound connection"
    assert high["own"].rule_text == "privilege escalation after this process made an outbound connection"
    assert [d.node for d in high["net-sudo"].descendants] == ["net-sudo-kid"]   # seeds inheritance
    assert [m.node for m in analysis.medium] == ["term-sudo", "fw"]

    capsys.readouterr()
    detector.print_report(G, analysis)
    out = capsys.readouterr().out
    assert ("[ANOMALY DETECTED] Process: net-sudo  comm='sudo'\n"
            "   -> TIER: HIGH (rule: privilege escalation after its ancestor net made an outbound connection)\n") in out


def _reader(G, name, binary=None, comm="git", exec_ts=1 * S, **mode):
    """A process that (optionally) execs `binary`, opens a secret (`mode`: read=, write=) and then connects out."""
    proc = _proc(G, name, comm=comm)
    if binary is not None:
        G.add_node(binary, type="file_binary")
        G.add_edge(proc, binary, relation="EXECUTES", timestamp=exec_ts)
    G.add_node(SECRET, type="file_data")
    G.add_edge(proc, SECRET, relation="OPENS", fd=3, timestamp=2 * S, **mode)
    _connect(G, proc, 443, 3 * S, ip="203.0.113.77")
    return proc


def test_rule1_allowlist_matches_the_executed_binary_not_comm(model):
    G = nx.DiGraph()
    # The real binary is exempt unless it can have sent the secret: a write-only open is a download.
    _reader(G, "real-git", "/usr/bin/git", read=False, write=True)
    _reader(G, "git-upload", "/usr/bin/git", read=True, write=False)
    _reader(G, "apt", "/usr/lib/apt/methods/https", comm="https", read=True, write=False)   # not a transfer tool
    _reader(G, "tmp-git", "/tmp/git")                        # comm is "git", the binary is not /usr/bin/git
    _reader(G, "bare-git", "git")                            # relative paths are never allowlisted
    _reader(G, "dotdot", "/usr/lib/apt/methods/../../../../tmp/x", comm="http")
    _reader(G, "no-exec")                                    # renamed itself to "git", never exec'd anything
    _reader(G, "exec-after", "/usr/bin/git", exec_ts=4 * S)  # connected first, exec'd git afterwards

    # PATH search: the failed attempts come first, the last exec is what runs.
    _reader(G, "path-search", "/usr/bin/git", exec_ts=1 * S, read=False, write=True)
    G.add_edge("path-search", "/usr/local/bin/git", relation="EXECUTES", timestamp=S // 2)
    _reader(G, "then-evil", "/usr/bin/git", exec_ts=S // 2)
    G.add_edge("then-evil", "/tmp/evil", relation="EXECUTES", timestamp=1 * S)

    high = {h.node: h.reason for h in detector.analyze(G, model=model).high}
    assert high == {n: "rule1" for n in ("git-upload", "tmp-git", "bare-git", "dotdot", "no-exec", "exec-after",
                                         "then-evil")}


def test_rule1_fires_when_the_connection_comes_first(model):
    G = nx.DiGraph()
    G.add_node(SECRET, type="file_data")
    for name, connect_ts, open_ts in (("connect-first", 1 * S, 2 * S), ("read-first", 2 * S, 1 * S),
                                      ("too-late", 1 * S, 60 * S), ("too-early", 60 * S, 1 * S)):
        _proc(G, name)
        _connect(G, name, 443, connect_ts, ip="203.0.113.77")
        G.add_edge(name, SECRET, relation="OPENS", fd=3, timestamp=open_ts)

    # For an allowlisted transfer tool the direction decides, not the order.
    for name, read in (("git-download", False), ("git-upload", True)):
        _proc(G, name, comm="git")
        G.add_edge(name, "/usr/bin/git", relation="EXECUTES", timestamp=1 * S)
        _connect(G, name, 443, 2 * S, ip="203.0.113.77")
        G.add_edge(name, SECRET, relation="OPENS", fd=3, timestamp=3 * S, read=read, write=not read)

    high = {h.node: (h.reason, h.rule_text) for h in detector.analyze(G, model=model).high}
    assert high == {
        "connect-first": ("rule1", "outbound connection followed by sensitive file read"),
        "read-first": ("rule1", "sensitive file read followed by outbound connection"),
        "git-upload": ("rule1", f"allowlisted transfer tool sent sensitive file {SECRET}"),
    }


R, W, RW = dict(read=True, write=False), dict(read=False, write=True), dict(read=True, write=True)
KEY = "/home/u/.ssh/id_ed25519"


def _ssh(G, name, exec_ts):
    """An ssh client as traced: reads its config and identity, connects, then rereads the identity."""
    _proc(G, name, comm="ssh")
    G.add_edge(name, "/usr/bin/ssh", relation="EXECUTES", timestamp=exec_ts)
    for path in ("/home/u/.ssh/config", KEY, KEY + ".pub", "/home/u/.ssh/known_hosts"):
        G.add_edge(name, path, relation="OPENS", fd=3, timestamp=exec_ts + S // 100, **R)
    _connect(G, name, 22, exec_ts + S // 50, ip="203.0.113.77")


@pytest.mark.parametrize("tool, path, mode, receiver_writes, sent", [
    ("scp", "/home/u/.ssh/id_rsa", R, None, True),            # upload
    ("scp", "/home/u/app/.env", {}, None, True),              # capture without the attributes: counts as a read
    ("scp", "/home/u/app/.env", W, None, False),              # download
    ("scp", "/home/u/.ssh/id_rsa.pub", R, None, False),       # not secret
    ("scp", "/etc/passwd", R, None, False),                   # weak pattern
    ("sftp", "/home/u/app/.env", R, None, True),
    ("sftp", "/home/u/app/.env", W, None, False),
    ("rsync", ".env", R, None, True),
    ("rsync", ".env", R, ".env.36fnnw", False),               # download: old copy read for the delta
    ("rsync", ".env", R, ".env", False),                      # same, --inplace
    ("rsync", ".env", R, "other/.env.production", True),      # an unrelated write proves nothing
])
def test_transfer_tool_is_high_only_for_uploads(model, tool, path, mode, receiver_writes, sent):
    G = nx.DiGraph()
    _proc(G, "tool", comm=tool)
    G.add_edge("tool", f"/usr/bin/{tool}", relation="EXECUTES", timestamp=1 * S)
    _ssh(G, "ssh", 2 * S)
    G.add_edge("tool", "ssh", relation="FORKED", timestamp=2 * S)
    G.add_edge("tool", path, relation="OPENS", fd=3, timestamp=3 * S, **mode)   # after ssh connected
    if receiver_writes:
        G.add_edge("tool", _proc(G, "receiver", comm=tool), relation="FORKED", timestamp=3 * S)
        G.add_edge("receiver", receiver_writes, relation="OPENS", fd=3, timestamp=4 * S, **RW)

    high = {h.node: h.rule_text for h in detector.analyze(G, model=model).high}
    assert high == ({"tool": f"allowlisted transfer tool sent sensitive file {path}"} if sent else {})


def test_ssh_is_high_only_when_a_secret_is_redirected_into_it(model):
    G = nx.DiGraph()
    # The shell opens the redirect in the process that then execs ssh.
    for name, before_exec, mode in (("login", None, {}), ("stdin", S // 100, R), ("stdin-rdwr", S // 100, RW),
                                    ("stdout", S // 100, W), ("long-before", 6 * S, R)):
        _ssh(G, name, 10 * S)
        if before_exec:
            G.add_edge(name, "/home/u/.ssh/id_rsa", relation="OPENS", fd=0, timestamp=10 * S - before_exec, **mode)
    assert {h.node for h in detector.analyze(G, model=model).high} == {"stdin", "stdin-rdwr"}


def test_rule2_child_allowlist_matches_the_executed_binary(model):
    G = nx.DiGraph()
    G.add_node(SECRET, type="file_data")
    for parent, child, binary in (("p-real", "c-real", "/usr/bin/ssh"), ("p-fake", "c-fake", "/tmp/ssh")):
        _proc(G, parent)
        G.add_edge(parent, SECRET, relation="OPENS", fd=3, timestamp=1 * S)
        G.add_edge(parent, _proc(G, child, comm="ssh"), relation="FORKED", timestamp=2 * S)
        G.add_edge(child, binary, relation="EXECUTES", timestamp=3 * S)
        _connect(G, child, 2222, 4 * S, ip="203.0.113.77")

    high = {h.node: h.reason for h in detector.analyze(G, model=model).high}
    assert high == {"p-fake": "rule2", "c-fake": "rule2_child"}
