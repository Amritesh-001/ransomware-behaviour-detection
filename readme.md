# Ransomware Behaviour Detection and Automated File Backup System

A lightweight, **zero-dependency Python 3** endpoint defense prototype that detects ransomware-like file activity in real time using multi-indicator behavioral scoring—paired with an **automated, SHA-256 verified read-only backup vault** for clean, ransom-free recovery.

Built as a B.Tech 5th Semester Major Project (CSE – Cybersecurity) at **Rungta College of Engineering & Technology (RCET), Bhilai** under **Chhattisgarh Swami Vivekanand Technical University (CSVTU), Bhilai**.

---

## Features

- **Signature-Free Behavioral Detection:** Detects zero-day and polymorphic encryption behavior without relying on static malware hashes.
- **Multi-Indicator Risk Score (`0–100`):** Fuses five signals to prevent false alarms on legitimate compressed files (`.zip`, `.jpg`, `.png`):
  - **Shannon Entropy & Delta (`ΔH`):** Flags sharp jumps from readable plaintext toward encrypted ciphertext (`H(X) > 7.20` and `ΔH > 1.50`).
  - **File-Write Velocity:** Monitors burst modifications within a 5-second sliding window.
  - **Magic-Byte Header Integrity:** Validates real file signatures for PDF, PNG, JPEG, ZIP, DOCX, and XLSX.
  - **Extension Mutation Tracking:** Flags suspicious double or ransomware extensions (e.g., `.pdf.locked`, `.encrypted`).
  - **Canary (Decoy) Tripwires:** Hidden decoy files trigger an instant `CRITICAL` (`100`) alert with zero ambiguity.
- **Automated Immutable Backup Vault:** Stores clean snapshots in a segregated folder using **SHA-256 digests**, sets them read-only (`os.chmod`), and tracks metadata inside **SQLite**. Sync pauses automatically whenever Risk Score reaches `MEDIUM` (`≥ 50`).
- **Safe Built-In Simulator:** Includes `simulate_attack.py` to demonstrate all 6 test scenarios safely inside a temporary `./demo_sandbox` folder—never touching real user files.
- **Zero External Packages:** Runs on Windows, Linux, and macOS using only the Python 3 standard library.

---

## Project Structure

```text
ransomware_guard/
├── entropy.py           # Shannon entropy H(X), magic-byte headers & extension checks
├── detector.py          # Composite Risk Score engine, canary seeder & JSON forensic logger
├── backup.py            # SQLite-indexed, SHA-256 verified read-only backup vault & restore
├── main.py              # CLI runner for live directory monitoring & clean restore
├── simulate_attack.py   # Safe sandbox demo covering TC-01 through TC-06
└── README.md
```

---

## Composite Risk Score Formula

$$S(t) = w_1 \cdot E_{\text{score}} + w_2 \cdot V_{\text{score}} + w_3 \cdot M_{\text{score}} + w_4 \cdot X_{\text{score}} + w_5 \cdot C_{\text{flag}}$$

| Indicator | Behavioral Feature | Trigger Condition | Max Weight |
| :--- | :--- | :--- | ---: |
| `E_score` | Shannon Entropy & `ΔH` | `H(X) > 7.20` & (`ΔH > 1.50` or spoofed ext) | 30 pts |
| `V_score` | Write / Rename Velocity | `> 15` edits in 5-second window | 25 pts |
| `M_score` | Magic-Byte Header | Expected PDF/PNG/ZIP/DOCX header mismatch | 20 pts |
| `X_score` | Extension Mutation | Double or known ransomware extension | 15 pts |
| `C_flag` | Canary Decoy File | Any write, rename, or delete on decoy | 100 pts (override) |

| Risk Score | Severity | Automated Action |
| :--- | :--- | :--- |
| `0 – 29` | `NORMAL` | Continue monitoring; commit clean SHA-256 snapshots |
| `30 – 49` | `LOW` | Log suspicious event and elevate sampling |
| `50 – 69` | `MEDIUM` | Pause outbound backup sync and alert user |
| `70+` or Canary | `CRITICAL` | Pause sync, halt suspicious activity, prompt clean restore |

---

## Quick Start

### Prerequisites
- Python **3.10+** (no `pip install` required)

### 1. Clone the repository
```bash
git clone <your-repo-url>
cd ransomware-behaviour-detection
```

### 2. Run the safe viva demo (`TC-01` to `TC-06`)
```bash
python simulate_attack.py
```

#### Sample Output
```text
=== SAFE DEMO STARTED (2 clean files snapshotted, 2 canaries seeded) ===

TC-01 Normal edit       -> Risk=  1.7 | Severity=NORMAL   | ALLOW BACKUP
TC-02 Benign ZIP        -> Risk=  3.3 | Severity=NORMAL   | ALLOW BACKUP
TC-05 Spoofed .locked   -> Risk= 50.0 | Severity=MEDIUM   | PAUSE BACKUP SYNC; ALERT USER
TC-03 Bulk burst (18x)  -> Risk= 55.0 | Severity=MEDIUM   | PAUSE BACKUP SYNC; ALERT USER
TC-04 Canary tripwire   -> Risk=100.0 | Severity=CRITICAL | PAUSE SYNC & HALT PROCESS
TC-06 Clean vault restore -> Restored 3/3 tracked files with SHA-256 match
      Verified restored text: "Ransomware defence notes. Clean readable plaintext content."

Forensic log written to: ./demo_forensic_events.jsonl
```

### 3. Live directory monitoring & recovery
```bash
# Monitor a directory and snapshot clean files
python main.py --watch ./test_workspace --vault ./secure_backup_vault

# Restore latest SHA-256 verified clean snapshots
python main.py --watch ./test_workspace --vault ./secure_backup_vault --restore
```

---

## Limitations & Future Scope

- Runs in user space using `64 KB` chunk sampling; privileged malware running as administrator could attempt to stop the monitor, and partial encryption past the first `64 KB` is not sampled.
- Planned enhancements: kernel-level file system hooks (Windows Minifilter / Linux `eBPF`), machine-learning threshold tuning, and a centralized web SOC dashboard with immutable cloud backups.

---

## Team & Supervision

- **Amritesh Raj** — CSVTU Roll No. `301313124010`, Enrollment No. `CE6243`
- **Niraj Kumar Sharma** — CSVTU Roll No. `301313123064`, Enrollment No. `CD4058`
- **Prashant Kumar Chandra** — CSVTU Roll No. `301313123034`, Enrollment No. `CD2474`

**Project Guide:** Prof. K. J. Satao  
**Head of Department:** Prof. Ajay Kushwah  
**Institution:** Department of Computer Science & Engineering, Rungta College of Engineering & Technology (RCET), Bhilai, Chhattisgarh, India

---

## References

1. C. E. Shannon, *"A Mathematical Theory of Communication,"* Bell System Technical Journal, vol. 27, no. 3, pp. 379–423, 1948.
2. Sophos Ltd., *"The State of Ransomware 2025,"* June 2025.
3. Verizon Business, *"2025 Data Breach Investigations Report (DBIR),"* 2025.
4. K. Lee et al., *"Effective Ransomware Detection Using Entropy Estimation of Files for Cloud Services,"* PMC10057538, 2023.
5. *Comparison of Entropy Calculation Methods for Ransomware Detection,* arXiv:2210.13376v1, 2022.
