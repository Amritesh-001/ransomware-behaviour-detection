"""Multi-indicator behavioral ransomware detection engine."""
import json
import os
import time
from collections import deque

from backup import BackupVault
from entropy import (
    calculate_shannon_entropy,
    check_magic_header,
    has_suspicious_extension,
)

ENTROPY_THRESHOLD = 7.20
DELTA_H_THRESHOLD = 1.50
VELOCITY_WINDOW_SEC = 5.0
VELOCITY_LIMIT = 15
CANARY_FILENAMES = {".budget_2026_canary.xlsx", "_accounts_master.txt"}


def seed_canaries(watch_dir: str) -> list[str]:
    """Plant decoy canary files inside the monitored directory."""
    os.makedirs(watch_dir, exist_ok=True)
    created = []
    for name in sorted(CANARY_FILENAMES):
        path = os.path.join(watch_dir, name)
        if not os.path.exists(path):
            with open(path, "w", encoding="utf-8") as f:
                f.write("CANARY DECOY RECORD - DO NOT MODIFY OR DELETE.\n")
        created.append(path)
    return created


class BehavioralDetector:
    """Computes composite Risk Score S(t) aligned with Thesis Equation 4.3."""

    def __init__(self, vault: BackupVault, log_path: str = "./forensic_events.jsonl"):
        self.vault = vault
        self.log_path = log_path
        self.recent_events = deque()
        self.sync_paused = False
        self.baseline_entropy: dict[str, float] = {}

    def baseline_directory(self, watch_dir: str) -> int:
        """Snapshot initial clean files and record their baseline entropy."""
        count = 0
        for root, _, files in os.walk(watch_dir):
            for fname in files:
                if fname in CANARY_FILENAMES:
                    continue
                path = os.path.abspath(os.path.join(root, fname))
                h = calculate_shannon_entropy(path)
                self.baseline_entropy[path] = h
                self.vault.commit_snapshot(path, h)
                count += 1
        return count

    def _velocity_score(self) -> float:
        now = time.time()
        self.recent_events.append(now)
        while self.recent_events and now - self.recent_events[0] > VELOCITY_WINDOW_SEC:
            self.recent_events.popleft()
        return min(1.0, len(self.recent_events) / VELOCITY_LIMIT)

    def _log_event(self, payload: dict):
        with open(self.log_path, "a", encoding="utf-8") as f:
            f.write(json.dumps(payload) + "\n")

    def evaluate_file(self, file_path: str, event_type: str = "modified") -> dict:
        """Score a single file event and return structured alert details."""
        abs_path = os.path.abspath(file_path)
        name = os.path.basename(abs_path)

        # Immediate critical override on decoy canary access
        if name in CANARY_FILENAMES:
            self.sync_paused = True
            result = {
                "timestamp": round(time.time(), 3),
                "file": name,
                "event": event_type,
                "risk_score": 100.0,
                "severity": "CRITICAL",
                "reason": "Canary decoy file triggered",
                "action": "PAUSE SYNC & HALT PROCESS",
            }
            self._log_event(result)
            return result

        h_now = calculate_shannon_entropy(abs_path)
        h_prev = self.baseline_entropy.get(abs_path, h_now)
        delta_h = h_now - h_prev

        # Indicator scores matching Thesis Table 4.1
        e_score = 1.0 if (h_now > ENTROPY_THRESHOLD and (delta_h > DELTA_H_THRESHOLD or has_suspicious_extension(abs_path))) else 0.0
        v_score = self._velocity_score()
        m_score = 0.0 if check_magic_header(abs_path) else 1.0
        x_score = 1.0 if has_suspicious_extension(abs_path) else 0.0

        risk = round((30 * e_score) + (25 * v_score) + (20 * m_score) + (15 * x_score), 1)

        if risk >= 70:
            severity = "CRITICAL"
            action = "SUSPEND & TERMINATE; RESTORE FROM VAULT"
            self.sync_paused = True
        elif risk >= 50:
            severity = "MEDIUM"
            action = "PAUSE BACKUP SYNC; ALERT USER"
            self.sync_paused = True
        elif risk >= 30:
            severity = "LOW"
            action = "LOG & ELEVATE SAMPLING"
        else:
            severity = "NORMAL"
            action = "ALLOW BACKUP"
            if not self.sync_paused and x_score == 0.0 and os.path.isfile(abs_path):
                self.baseline_entropy[abs_path] = h_now
                self.vault.commit_snapshot(abs_path, h_now)

        result = {
            "timestamp": round(time.time(), 3),
            "file": name,
            "event": event_type,
            "entropy": round(h_now, 2),
            "delta_h": round(delta_h, 2),
            "risk_score": risk,
            "severity": severity,
            "action": action,
        }
        self._log_event(result)
        return result
