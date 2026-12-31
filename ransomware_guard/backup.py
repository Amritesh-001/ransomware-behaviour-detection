"""SHA-256 content-addressed immutable backup vault & recovery module."""
import hashlib
import os
import shutil
import sqlite3
import stat
import time


class BackupVault:
    def __init__(self, vault_dir: str = "./secure_backup_vault"):
        self.vault_dir = os.path.abspath(vault_dir)
        os.makedirs(self.vault_dir, exist_ok=True)
        self.db_path = os.path.join(self.vault_dir, "manifest.db")
        self._init_db()

    def _init_db(self):
        with sqlite3.connect(self.db_path) as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS snapshots (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    original_path TEXT NOT NULL,
                    vault_path TEXT NOT NULL,
                    sha256 TEXT NOT NULL,
                    entropy REAL NOT NULL,
                    created_at REAL NOT NULL
                )
                """
            )

    @staticmethod
    def sha256_digest(file_path: str) -> str:
        h = hashlib.sha256()
        with open(file_path, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()

    def commit_snapshot(self, src_path: str, entropy_value: float) -> tuple[str, str]:
        """Store a clean file read-only inside the vault using its SHA-256 hash."""
        src_abs = os.path.abspath(src_path)
        digest = self.sha256_digest(src_abs)
        base = os.path.basename(src_abs)
        dest = os.path.join(self.vault_dir, f"{digest[:12]}_{base}")
        if not os.path.exists(dest):
            shutil.copy2(src_abs, dest)
            # Mark read-only so untrusted user-space scripts cannot overwrite it
            os.chmod(dest, stat.S_IRUSR | stat.S_IRGRP | stat.S_IROTH)
        with sqlite3.connect(self.db_path) as conn:
            conn.execute(
                "INSERT INTO snapshots (original_path, vault_path, sha256, entropy, created_at) "
                "VALUES (?, ?, ?, ?, ?)",
                (src_abs, dest, digest, entropy_value, time.time()),
            )
        return dest, digest

    def latest_snapshot(self, original_path: str):
        """Return (vault_path, sha256, entropy) for the newest clean snapshot."""
        src_abs = os.path.abspath(original_path)
        with sqlite3.connect(self.db_path) as conn:
            row = conn.execute(
                "SELECT vault_path, sha256, entropy FROM snapshots "
                "WHERE original_path = ? ORDER BY id DESC LIMIT 1",
                (src_abs,),
            ).fetchone()
        return row

    def restore_all(self, target_dir: str) -> list[tuple[str, bool]]:
        """Restore the latest verified clean copy of every tracked file."""
        target_abs = os.path.abspath(target_dir)
        os.makedirs(target_abs, exist_ok=True)
        results = []
        with sqlite3.connect(self.db_path) as conn:
            rows = conn.execute(
                "SELECT DISTINCT original_path FROM snapshots"
            ).fetchall()
        for (orig_path,) in rows:
            if not orig_path.startswith(target_abs):
                continue
            snap = self.latest_snapshot(orig_path)
            if not snap:
                continue
            vault_path, expected_hash, _ = snap
            if not os.path.exists(vault_path):
                results.append((orig_path, False))
                continue
            actual_hash = self.sha256_digest(vault_path)
            if actual_hash != expected_hash:
                results.append((orig_path, False))
                continue
            os.makedirs(os.path.dirname(orig_path), exist_ok=True)
            shutil.copy2(vault_path, orig_path)
            # Ensure restored working copy is writable
            os.chmod(orig_path, stat.S_IRUSR | stat.S_IWUSR | stat.S_IRGRP | stat.S_IROTH)
            results.append((orig_path, True))
        return results
