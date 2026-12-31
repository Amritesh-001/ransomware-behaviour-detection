"""
Safe viva demonstration & test suite (TC-01 to TC-06 from Thesis Chapter 5).
ONLY operates inside a temporary ./demo_sandbox folder. Never touches real files.
"""
import os
import shutil
import zipfile

from backup import BackupVault
from detector import BehavioralDetector, seed_canaries

SANDBOX = "./demo_sandbox"
VAULT = "./demo_vault"
LOG = "./demo_forensic_events.jsonl"


def reset_sandbox():
    for p in (SANDBOX, VAULT):
        if os.path.exists(p):
            # Restore write permission on read-only vault files before cleanup
            for root, _, files in os.walk(p):
                for f in files:
                    try:
                        os.chmod(os.path.join(root, f), 0o644)
                    except OSError:
                        pass
            shutil.rmtree(p)
    if os.path.exists(LOG):
        os.remove(LOG)
    os.makedirs(SANDBOX, exist_ok=True)


def run_demo():
    reset_sandbox()
    vault = BackupVault(VAULT)
    detector = BehavioralDetector(vault, log_path=LOG)

    # Create clean dummy corpus
    notes_path = os.path.join(SANDBOX, "semester_notes.txt")
    pdf_path = os.path.join(SANDBOX, "project_report.pdf")
    with open(notes_path, "w", encoding="utf-8") as f:
        f.write("Ransomware defence notes. Clean readable plaintext content.\n" * 40)
    with open(pdf_path, "wb") as f:
        f.write(b"%PDF-1.7\n" + b"Normal structured PDF document body. " * 60)

    canaries = seed_canaries(SANDBOX)
    n_clean = detector.baseline_directory(SANDBOX)
    print(f"=== SAFE DEMO STARTED ({n_clean} clean files snapshotted, {len(canaries)} canaries seeded) ===\n")

    # TC-01: Normal document editing
    with open(notes_path, "a", encoding="utf-8") as f:
        f.write("Added one more clean paragraph for revision.\n")
    r1 = detector.evaluate_file(notes_path, "modified")
    print(f"TC-01 Normal edit       -> Risk={r1['risk_score']:5.1f} | Severity={r1['severity']:8s} | {r1['action']}")

    # TC-02: Benign high-entropy ZIP archive creation (valid ZIP header)
    zip_path = os.path.join(SANDBOX, "notes_backup.zip")
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.write(notes_path, arcname="semester_notes.txt")
    r2 = detector.evaluate_file(zip_path, "created")
    print(f"TC-02 Benign ZIP        -> Risk={r2['risk_score']:5.1f} | Severity={r2['severity']:8s} | {r2['action']}")

    # TC-05: Extension spoofing + header corruption (.pdf -> .pdf.locked)
    spoof_path = pdf_path + ".locked"
    with open(spoof_path, "wb") as f:
        f.write(os.urandom(4096))
    r5 = detector.evaluate_file(spoof_path, "renamed")
    print(f"TC-05 Spoofed .locked   -> Risk={r5['risk_score']:5.1f} | Severity={r5['severity']:8s} | {r5['action']}")

    # TC-03: Simulated rapid bulk encryption burst (random bytes overwrite)
    last_r3 = None
    for i in range(18):
        p = os.path.join(SANDBOX, f"doc_{i:02d}.txt")
        with open(p, "w", encoding="utf-8") as f:
            f.write("Readable baseline text line.\n" * 30)
        detector.baseline_entropy[os.path.abspath(p)] = 4.2
        with open(p, "wb") as f:
            f.write(os.urandom(4096))
        last_r3 = detector.evaluate_file(p, "modified")
    print(f"TC-03 Bulk burst (18x)  -> Risk={last_r3['risk_score']:5.1f} | Severity={last_r3['severity']:8s} | {last_r3['action']}")

    # TC-04: Canary decoy file hit
    with open(canaries[0], "a", encoding="utf-8") as f:
        f.write("TAMPERED")
    r4 = detector.evaluate_file(canaries[0], "modified")
    print(f"TC-04 Canary tripwire   -> Risk={r4['risk_score']:5.1f} | Severity={r4['severity']:8s} | {r4['action']}")

    # Corrupt working notes file to prove clean restore
    with open(notes_path, "wb") as f:
        f.write(os.urandom(2048))

    # TC-06: SHA-256 verified point-in-time restore
    restored = vault.restore_all(SANDBOX)
    ok_count = sum(1 for _, ok in restored if ok)
    print(f"TC-06 Clean vault restore -> Restored {ok_count}/{len(restored)} tracked files with SHA-256 match")
    with open(notes_path, "r", encoding="utf-8") as f:
        sample = f.readline().strip()
    print(f"      Verified restored text: \"{sample}\"")
    print(f"\nForensic log written to: {LOG}")


if __name__ == "__main__":
    run_demo()
