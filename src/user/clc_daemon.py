#!/usr/bin/env python3
import os
import time
import errno
import json
import subprocess
from pathlib import Path
import psutil 
from clc_alerts import write_hidden_pids, read_hidden_pids

BASE_DIR = Path(__file__).resolve().parents[2]
OUTPUT_DIR = BASE_DIR / "output"
OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
SIM_HIDDEN_FILE = OUTPUT_DIR / "rootkit_sim_hidden.json"   # written only by script/rootkit_sim.py

def get_proc_pids():
    """
    Enumerates all active PIDs currently visible in the /proc filesystem.

    A real rootkit hides a PID from every /proc reader on the system (e.g. an LD_PRELOAD readdir()
    hook, or a kernel module). We simulate it by running script/rootkit_sim.py -- a SEPARATE program, run in its own terminal -- marks a PID as hidden in
    output/rootkit_sim_hidden.json, and this function subtracts it from the real /proc listing, which
    is exactly the SET DIFFERENCE a real hide would produce. This daemon takes no flag and needs no
    knowledge of rootkit_sim.py; on a real system where nothing ever writes that file, this is a no-op.
    """
    try:
        real_pids = set(int(d) for d in os.listdir('/proc') if d.isdigit())
    except Exception:
        return set()
    return real_pids - read_hidden_pids(SIM_HIDDEN_FILE)

def _to_int(x):
    """bpftool may print a number, a hex string, or (without BTF) a list of little-endian byte strings."""
    if isinstance(x, int):
        return x
    if isinstance(x, str):
        return int(x, 16) if x.lower().startswith("0x") else int(x)
    if isinstance(x, list):
        return int.from_bytes(bytes(int(b, 16) if isinstance(b, str) else b for b in x), "little")
    raise ValueError(f"unsupported bpftool value: {x!r}")


def fetch_ebpf_kernel_pids():
    """
    Queries the live kernel space map 'active_kernel_pids' via bpftool.
    Returns a dictionary mapping PID (int) -> Kernel Timestamp (int).
    """
    kernel_pids = {}
    try:
        # Dump the map contents in JSON format using bpftool
        raw_dump = subprocess.check_output(
            "sudo bpftool map dump name active_kernel_p", 
            shell=True, 
            stderr=subprocess.DEVNULL
        ).decode()
        
        if not raw_dump.strip():
            return kernel_pids
            
        parsed_data = json.loads(raw_dump)

        # bpftool's JSON shape differs between versions: older ones print a flat list of
        # {"key":..,"value":..}; newer ones wrap the pairs as [{"id":..,"name":..,"elements":[...]}].
        # Accept both (reading only the flat shape silently returned an empty map on newer bpftool).
        if isinstance(parsed_data, dict):
            parsed_data = [parsed_data]
        items = []
        for entry in parsed_data:
            if isinstance(entry, dict) and "elements" in entry:
                items.extend(entry["elements"])
            else:
                items.append(entry)

        for item in items:
            raw_key = item.get("formatted", {}).get("key", item.get("key"))
            raw_val = item.get("formatted", {}).get("value", item.get("value"))
            if raw_key is not None and raw_val is not None:
                kernel_pids[_to_int(raw_key)] = _to_int(raw_val)
    except Exception:
        # Returns empty if map isn't loaded yet or if bpftool fails
        pass
    return kernel_pids

def verify_hidden_pid(pid, initial_kernel_pids):
    """
    Section 3.5.3 Race Condition Mitigation Protocol:
    Differentiates true rootkit hiding tactics from normal Linux sub-threads and leaks.
    """
    # 1. Grace window for high-concurrency loops
    time.sleep(0.5)

    # 2. Check if it's still tracked by the kernel map
    current_kernel_pids = fetch_ebpf_kernel_pids()
    if pid not in current_kernel_pids:
        return "CLEARED_RACE"

    # 3. Handle thread-group validation
    # Check if this PID is actually a sub-thread of a DIFFERENT active process.
    # NOTE (fix): a process's own main thread always has t.id == p.pid, since
    # that's just how Linux thread-group leaders work. Checking pid against
    # p.threads() for the process whose own pid *is* pid trivially matches
    # every single-threaded process against itself, which previously caused
    # real hidden processes to be misclassified as STUCK_MAP_ENTRY instead of
    # ROOTKIT. Skipping p.pid == pid makes this only match genuine sub-threads
    # belonging to some other process's thread group.
    is_sub_thread = False
    try:
        # Check if the ID is tracked anywhere within active process thread charts
        for p in psutil.process_iter(['pid']):
            if p.pid == pid:
                continue
            try:
                # Scan the task IDs of the process
                if pid in [t.id for t in p.threads()]:
                    is_sub_thread = True
                    break
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
    except Exception:
        pass

    if is_sub_thread:
        # It's a normal thread. It doesn't get a /proc/<pid> folder, 
        # but it shouldn't leak in the map forever once it stops.
        return "STUCK_MAP_ENTRY"

    # 4. Standard validation loop for normal monolithic tasks
    is_alive = False
    is_zombie = False
    try:
        proc = psutil.Process(pid)
        if proc.status() == psutil.STATUS_ZOMBIE:
            is_zombie = True
        else:
            is_alive = True
    except psutil.NoSuchProcess:
        is_alive = False
    except psutil.AccessDenied:
        is_alive = True

    visible_in_proc = pid in get_proc_pids()

    # CRITICAL VERDICT:
    if is_alive and not is_zombie and not visible_in_proc:
        return "ROOTKIT" 
        
    if is_zombie or (not is_alive and not visible_in_proc):
        return "STUCK_MAP_ENTRY"
        
    return "CLEARED_RACE"

def run_cross_layer_consistency_check():
    """Live daemon monitoring engine comparing eBPF kernel state against /proc scans."""
    print("[K-GUARD] CLC DAEMON: Cross-Layer Consistency Check Engine initialized.")
    print("Continuous Monitoring Target: 'active_kernel_pids' eBPF Map.")
    
    # Ensure bpftool is available on the host system
    try:
        subprocess.check_output("which bpftool", shell=True)
    except subprocess.CalledProcessError:
        print("Error: 'bpftool' utility is missing. Install it using: sudo apt install linux-tools-common")
        return

    # Keep track of previously loaded graph to append alert attributes if it exists
    last_published = None   # forces one initial write so a stale alerts file from a previous run is cleared

    while True:
        try:
            # 1. Fetch live user-space view
            proc_pids = get_proc_pids()

            # 2. Fetch live kernel-space ground-truth view
            kernel_pids_dict = fetch_ebpf_kernel_pids()
            kernel_pids = set(kernel_pids_dict.keys())

            # If the map is empty, monitor might not be running or no forks occurred yet
            if not kernel_pids:
                time.sleep(2.5)
                continue

            # 3. Compute Set Discrepancy (Present in Kernel eBPF, but invisible to /proc)
            candidate_hidden_pids = kernel_pids - proc_pids

            confirmed_hidden = set()

            for pid in candidate_hidden_pids:
                # Mitigate race conditions and map leaks before alerting
                status = verify_hidden_pid(pid, kernel_pids_dict)
                
                if status == "ROOTKIT":
                    print(f"[CRITICAL ALERT] CLC DETECTED HIDDEN PROCESS: PID {pid}!")
                    print(f"   -> This process occupies active slots in eBPF scheduler tracking maps.")
                    print(f"   -> The PID has been actively stripped from the user-space /proc file tree.")
                    print(f"   -> Verdict: Verified Kernel Rootkit/Evasive Malware Activity.\n")
                    
                    confirmed_hidden.add(pid)

                elif status == "STUCK_MAP_ENTRY":
                    # Convert the base-10 PID into 4 exact little-endian bytes
                    # This ensures it maps cleanly to a u32 key inside the eBPF map
                    pid_bytes = pid.to_bytes(4, byteorder='little')
                    hex_bytes_str = " ".join(f"0x{b:02x}" for b in pid_bytes)
                    
                    print(f"🧹 [MEM_CLEANUP] Purging orphaned PID {pid} (Bytes: {hex_bytes_str}) from eBPF map...")
                    
                    # Pass the explicit 4-byte key array directly to the kernel
                    subprocess.run(
                        f"sudo bpftool map delete name active_kernel_p key {hex_bytes_str}", 
                        shell=True, 
                        stderr=subprocess.DEVNULL
                    )

            # 4. Publish the confirmed set for graphengine to mark (only when it changes, so a PID that
            #    vanished from the kernel map or reappeared in /proc drops out automatically).
            if confirmed_hidden != last_published:
                write_hidden_pids(confirmed_hidden)
                last_published = set(confirmed_hidden)

            # Check consistency every 2.5 seconds as planned
            time.sleep(2.5)

        except KeyboardInterrupt:
            print("\nStopping Cross-Layer Consistency monitoring cleanly.")
            break
        except Exception as e:
            print(f"[CLC ERROR] Loop Exception: {e}")
            time.sleep(2.5)

if __name__ == "__main__":
    # Check for root permissions required to interface with bpftool maps
    if os.getuid() != 0:
        print("❌ Error: This daemon requires root privileges to read eBPF structures.")
        print("   Please run using: sudo python3 src/user/clc_daemon.py")
        exit(1)

    run_cross_layer_consistency_check()
