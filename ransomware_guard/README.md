# Ransomware Behaviour Detection & Automated File Backup System

Ready-to-run Python 3 prototype matching your CSVTU/RCET 5th-semester major project thesis and 7-slide PPT. **Zero external pip packages required** (uses only the Python standard library).

## Quick Start (2-Minute Viva Demo)

1. Unzip this folder and open a terminal inside it.
2. Run the safe test suite (TC-01 to TC-06 from Chapter 5):
   ```bash
   python simulate_attack.py
   ```
   (It ONLY touches a temporary `./demo_sandbox` folder—never your real files.)
3. To monitor any folder live:
   ```bash
   python main.py --watch ./test_workspace --vault ./secure_backup_vault
   ```
4. To restore clean SHA-256 verified snapshots after an alert:
   ```bash
   python main.py --watch ./test_workspace --vault ./secure_backup_vault --restore
   ```

## Files Included

| File | What It Does |
| :--- | :--- |
| `entropy.py` | Shannon entropy `H(X)` calculator, magic-byte header checker, and suspicious extension detector |
| `backup.py` | SQLite-indexed, SHA-256 verified, read-only backup vault & restore module |
| `detector.py` | Multi-indicator Risk Score engine (`E_score`, `V_score`, `M_score`, `X_score`, `C_flag`) + canary seeder |
| `main.py` | Live directory monitor & restore CLI |
| `simulate_attack.py` | Safe 6-scenario test runner proving detection & recovery live during viva |

## Likely Viva Questions (Quick Answers)

- **Why not normal antivirus?** Normal AV checks known file hashes; new/polymorphic ransomware changes its hash every time. Ours watches *behavior* (entropy jumps, burst writes, headers, canary files).
- **What about ZIP files?** ZIP files have high entropy too, so our system checks **entropy delta (ΔH)**, **magic-byte headers (`PK\x03\x04`)**, and **write velocity** together to avoid false alarms.
- **How does backup stay safe?** Snapshots are stored in a separate vault, hashed with **SHA-256**, marked **read-only**, and sync pauses automatically on Medium/Critical alerts.
# ransomware-behaviour-detection
# ransomware-behaviour-detection
