#!/usr/bin/env python3
"""
K-Guard Privilege-Escalation-After-Network-Shell Simulator

Connects to a loopback listener, spawns a shell from the connected process, and
runs a non-interactive `sudo -n true` from that shell. Tests whether privilege
escalation originating from a network-spawned process is still caught now that
PRIVILEGE_ESCALATION-only processes are reported as MEDIUM rather than HIGH
(a process with both a network parent AND an escalation signal should still be
flagged; this script lets you check that).

Requires a listener on the target port first, e.g.:
  nc -lvnp 6000

Requires passwordless sudo for `sudo -n true` to succeed instead of just
failing gracefully; this script never supplies a password and never hangs.
To set that up (NOT done by this script):
  echo "$USER ALL=(ALL) NOPASSWD: /usr/bin/true" | sudo tee /etc/sudoers.d/kguard_test
"""

import argparse
import os
import socket
import subprocess
import sys


def run(target_ip, target_port):
    print(f"[*] Starting privesc-after-network-shell simulation (PID: {os.getpid()})")
    print(f"[*] Connecting to {target_ip}:{target_port}...")

    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(5.0)
        s.connect((target_ip, target_port))
    except ConnectionRefusedError:
        print(f"[-] Connection refused! Start a listener first: nc -lvnp {target_port}")
        sys.exit(1)
    except Exception as e:
        print(f"[-] Network error occurred: {e}")
        sys.exit(1)

    print("[+] Connected. Spawning a shell from this network-connected process...")

    # Spawn a child shell (this is the EXECUTES edge from a process that already
    # has a CONNECTED_TO edge), then run sudo -n true from it.
    try:
        result = subprocess.run(
            ["/bin/sh", "-c", "sudo -n true"],
            timeout=5,
            capture_output=True,
            text=True,
        )
    except subprocess.TimeoutExpired:
        print("[-] sudo -n true hung or prompted for a password; aborting without waiting.")
        s.close()
        sys.exit(1)

    if result.returncode == 0:
        print("[+] sudo -n true succeeded: privilege escalation step completed.")
    else:
        print("[-] sudo -n true failed (passwordless sudo likely not configured).")
        print("    Set it up with:")
        print('    echo "$USER ALL=(ALL) NOPASSWD: /usr/bin/true" | sudo tee /etc/sudoers.d/kguard_test')
        if result.stderr:
            print(f"    stderr: {result.stderr.strip()}")

    s.close()
    print("[*] Done. Connection closed.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="K-Guard Privesc-After-Network-Shell Simulator")
    parser.add_argument("--ip", default="127.0.0.1", help="Destination IP (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=6000, help="Destination Port (default: 6000)")
    args = parser.parse_args()
    run(args.ip, args.port)
