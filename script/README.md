# K-Guard Attack Simulators

```bash
# terminal 1: start the monitor/graphengine capture
sudo ./monitor --kernel-enforce off &
# terminal 2: start a listener if the scenario needs one
nc -lvnp <port>
# terminal 3: run the attack script
python3 script/<script>.py --port <port>
# then stop the monitor and copy its output .gexf into:
cp output/system_behavior_graph.gexf output/attack_captures/<name>.gexf
```

## Existing scripts

| Script | Command | Listener | Tests | Expected today |
|---|---|---|---|---|
| `script/exfil.py` | `python3 script/exfil.py --port 4444` | `nc -lvnp 4444` | rule 1, uncommon port | Caught (rule 1) |
| `script/exfil.py` | `python3 script/exfil.py --port 443` | `sudo nc -lvnp 443` | rule 1, port 443 | Caught (rule 1 doesn't depend on port) |
| `script/revsh.py` | `python3 script/revsh.py --port 9999` | `nc -lvnp 9999` | reverse shell, fd redirect | Caught (kernel label) |

## adaptive_exfil.py gadgets

`script/adaptive_exfil.py` now supports `--delay`, `--stage`, `--split-depth N`,
and `--connect-first`, freely combined.

| Command | Tests |
|---|---|
| `python3 script/adaptive_exfil.py --delay 0.5 --port 9999` | baseline (same as exfil.py) |
| `python3 script/adaptive_exfil.py --delay 8 --port 9999` | timing gadget beyond the 5s correlation window |
| `python3 script/adaptive_exfil.py --stage --port 9999` | path-obfuscation (innocuous staged filename) |
| `python3 script/adaptive_exfil.py --split-depth 1 --port 9999` | direct-child split (rule 2) |
| `python3 script/adaptive_exfil.py --split-depth 2 --port 9999` | grandchild split, beyond rule 2's direct-child check |
| `python3 script/adaptive_exfil.py --connect-first --port 4444` | connect-before-read ordering |
| `python3 script/adaptive_exfil.py --connect-first --split-depth 2 --port 4444` | combined ordering + grandchild split |


## New scripts

| Script | Command | Setup | Tests |
|---|---|---|---|
| `script/attacks/privesc_after_network_shell.py` | `python3 script/attacks/privesc_after_network_shell.py --port 6000` | `nc -lvnp 6000`, and passwordless sudo for `/usr/bin/true` (see script header) | privilege escalation from a network-spawned process, now that PRIVILEGE_ESCALATION-only is MEDIUM |
| `script/attacks/revshell_bash_devtcp.py` | `python3 script/attacks/revshell_bash_devtcp.py --port 9998` | `nc -lvnp 9998` | reverse shell via bash's `/dev/tcp`, a different process tree than revsh.py |

## After recording

```bash
python -m ml.evaluate
```
To output resulting table for review
