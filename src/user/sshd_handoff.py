"""
Reverse-shell label for socket -> stdio redirects, and its one exception: OpenSSH's own connection handoff.
Shared by graphengine.py and graphengine_live.py.

On every login the sshd listener accepts the client, forks, and the child puts the client's socket on stdin/stdout
before it execs sshd-session. sshd-session then does the same for sshd-auth. The kernel sees exactly what a reverse
shell does, and at that moment there is no exec yet that would tell them apart. So every redirect is labelled, and
the label is taken back at the process's first exec only if everything matches that handoff. Anything unexpected
(other port, other path, a connection sshd didn't accept, not root, ...) keeps the label.
"""
from collections import deque

REDIRECT_LABEL = "CRITICAL_REVERSE_SHELL_FD_REDIRECT"
REDIRECT_SCORE = 50

# OpenSSH >= 9.8 on Debian/Kali. Other ports, distributions and older versions are not excepted.
SSHD_PORT = 22
SSHD_SESSION = "/usr/lib/openssh/sshd-session"
SSHD_AUTH = "/usr/lib/openssh/sshd-auth"

# Labels the redirect label may replace. PRIVILEGE_ESCALATION is only MEDIUM in ml/detector.py: keeping it would
# hide a reverse shell started by a process that just became root. Any other label is HIGH already and is kept.
_REPLACEABLE_LABELS = (None, "PRIVILEGE_ESCALATION", REDIRECT_LABEL)

# Everything the engines set on a node for a redirect, besides the score
_REDIRECT_ATTRS = ("security_label", "has_fd_redirect", "redirected_fd", "socket_fd",
                   "redirect_dest_ip", "redirect_dest_port")

# Accepted connections remembered per listener. Only those sshd drops without forking stay in the list.
_MAX_ACCEPTED = 1024


class SshdHandoff:
    """Follows accept -> fork -> redirect -> exec per process node of G. Nodes must exist before they are passed in."""

    def __init__(self, G):
        self.G = G
        self._accepted = {}     # listener -> (remote ip, remote port) accepted on SSHD_PORT, not handed off yet
        self._redirects = {}    # node -> (remote ip, remote port, local port) of each redirect since its last exec
        self._execed = set()    # nodes that have exec'd
        self._cleared = {}      # node -> (its connection, the attributes and score that were taken back)

    def on_accept(self, node, event):
        if event.get("src_port") == SSHD_PORT:
            accepted = self._accepted.setdefault(node, deque(maxlen=_MAX_ACCEPTED))
            accepted.append((event.get("remote_ip"), event.get("remote_port")))

    def on_redirect(self, node, event):
        """Label the node as a reverse shell."""
        self._cleared.pop(node, None)
        self._redirects.setdefault(node, []).append(
            (event.get("dest_ip"), event.get("dest_port"), event.get("src_port")))
        self._mark(node, {"security_label": REDIRECT_LABEL, "has_fd_redirect": True}, REDIRECT_SCORE)

    def on_exec(self, node, event):
        """Take the label back if this exec completes an sshd handoff, or put it back if a cleared process execs
        again. Returns True if the node changed."""
        redirects = self._redirects.pop(node, [])
        first_exec = node not in self._execed
        self._execed.add(node)

        if node in self._cleared:
            _, taken, score = self._cleared.pop(node)
            self._mark(node, taken, score)
            return True
        if not first_exec or not self._is_handoff(node, event, redirects):
            return False

        attrs = self.G.nodes[node]
        taken = {k: attrs.pop(k) for k in _REDIRECT_ATTRS if k in attrs}
        score = REDIRECT_SCORE * len(redirects)
        attrs["security_score"] -= score
        self._cleared[node] = (redirects[0], taken, score)
        return True

    def forget(self, node):
        """The node was pruned from G."""
        self._accepted.pop(node, None)
        self._redirects.pop(node, None)
        self._execed.discard(node)
        self._cleared.pop(node, None)

    def _mark(self, node, new_attrs, score):
        attrs = self.G.nodes[node]
        label = attrs.get("security_label")
        attrs.update(new_attrs)
        if label not in _REPLACEABLE_LABELS:
            attrs["security_label"] = label
        attrs["security_score"] = attrs.get("security_score", 0) + score

    def _is_handoff(self, node, event, redirects):
        attrs = self.G.nodes[node]
        # escalated_to_root: the redirect label may have replaced, or kept out, a PRIVILEGE_ESCALATION label
        if attrs.get("security_label") != REDIRECT_LABEL or attrs.get("escalated_to_root"):
            return False
        if event.get("uid") != 0 or len(set(redirects)) != 1 or redirects[0][2] != SSHD_PORT:
            return False

        parent = next((p for p, _, d in self.G.in_edges(node, data=True) if d.get("relation") == "FORKED"), None)
        target = event.get("target")
        if target == SSHD_SESSION:
            accepted = self._accepted.get(parent, ())
            if redirects[0][:2] not in accepted:
                return False
            accepted.remove(redirects[0][:2])       # one handoff per accepted connection
            return True
        return target == SSHD_AUTH and parent in self._cleared and self._cleared[parent][0] == redirects[0]
