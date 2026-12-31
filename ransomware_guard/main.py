"""CLI runner to monitor a chosen directory in real time."""
import argparse
import os
import time

from backup import BackupVault
from detector import BehavioralDetector, seed_canaries


def run_poll_monitor(watch_dir: str, vault_dir: str, interval: float = 1.0):
    """Zero-dependency polling watcher (works on Windows/Linux without pip installs)."""
    vault = BackupVault(vault_dir)
    detector = BehavioralDetector(vault)
    seed_canaries(watch_dir)
    count = detector.baseline_directory(watch_dir)
    print(f"[RansomwareGuard] Baseline saved for {count} clean file(s) in {watch_dir}")
    print(f"[RansomwareGuard] Immutable vault ready at {vault_dir}")
    print("[RansomwareGuard] Monitoring... Press Ctrl+C to stop.")

    mtimes = {}
    for root, _, files in os.walk(watch_dir):
        for fname in files:
            p = os.path.abspath(os.path.join(root, fname))
            try:
                mtimes[p] = os.path.getmtime(p)
            except OSError:
                pass

    try:
        while True:
            time.sleep(interval)
            for root, _, files in os.walk(watch_dir):
                for fname in files:
                    p = os.path.abspath(os.path.join(root, fname))
                    try:
                        mt = os.path.getmtime(p)
                    except OSError:
                        continue
                    if p not in mtimes or mt > mtimes[p]:
                        ev = "created" if p not in mtimes else "modified"
                        mtimes[p] = mt
                        res = detector.evaluate_file(p, event_type=ev)
                        if res["severity"] != "NORMAL":
                            print(f"[{res['severity']}] {res['file']} | Risk={res['risk_score']} | {res['action']}")
    except KeyboardInterrupt:
        print("\n[RansomwareGuard] Stopped cleanly.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Ransomware Behaviour Detection & Backup Monitor")
    parser.add_argument("--watch", default="./test_workspace", help="Directory to protect")
    parser.add_argument("--vault", default="./secure_backup_vault", help="Backup vault directory")
    parser.add_argument("--restore", action="store_true", help="Restore latest clean snapshots")
    args = parser.parse_args()

    if args.restore:
        v = BackupVault(args.vault)
        restored = v.restore_all(args.watch)
        ok = sum(1 for _, status in restored if status)
        print(f"[Restore] Verified and restored {ok}/{len(restored)} file(s) to {args.watch}")
    else:
        run_poll_monitor(args.watch, args.vault)
