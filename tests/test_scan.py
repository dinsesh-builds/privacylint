import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from privacylint import scan_path


class ScanTests(unittest.TestCase):
    def test_secret_is_found_but_not_returned(self):
        with tempfile.TemporaryDirectory() as folder:
            Path(folder, "app.py").write_text("token = 'ghp_abcdefghijklmnopqrstuvwxyz'\n", encoding="utf-8")
            report = scan_path(folder)
            kinds = [f["kind"] for f in report["findings"]]
            self.assertIn("github token", kinds)
            self.assertNotIn("ghp_abcdefghijklmnopqrstuvwxyz", str(report))

    def test_open_cors_and_analytics(self):
        with tempfile.TemporaryDirectory() as folder:
            Path(folder, "app.py").write_text('allow_origins=["*"]\n', encoding="utf-8")
            Path(folder, "index.html").write_text("gtag('config', 'x')\n", encoding="utf-8")
            report = scan_path(folder)
            kinds = [f["kind"] for f in report["findings"]]
            self.assertIn("open CORS", kinds)
            self.assertIn("analytics", kinds)

    def test_exclude_skips_matching_paths(self):
        with tempfile.TemporaryDirectory() as folder:
            Path(folder, "app.py").write_text("allow_origins=['*']\n", encoding="utf-8")
            report = scan_path(folder, exclude=("app.py",))
            self.assertFalse(any(f["severity"] == "medium" for f in report["findings"]))

    def test_env_file_is_flagged(self):
        with tempfile.TemporaryDirectory() as folder:
            Path(folder, ".env").write_text("A=1\n", encoding="utf-8")
            report = scan_path(folder)
            self.assertTrue(any(f["kind"] == "sensitive filename" for f in report["findings"]))

    def test_noreply_commits_are_ignored(self):
        with tempfile.TemporaryDirectory() as folder:
            try:
                subprocess.run(["git", "init", "-q", folder], check=True)
                subprocess.run(["git", "-C", folder, "config", "user.email", "123+dinsesh-builds@users.noreply.github.com"], check=True)
                subprocess.run(["git", "-C", folder, "config", "user.name", "dinsesh-builds"], check=True)
                Path(folder, "a.txt").write_text("a\n", encoding="utf-8")
                subprocess.run(["git", "-C", folder, "add", "a.txt"], check=True)
                subprocess.run(["git", "-C", folder, "commit", "-q", "-m", "add"], check=True)
            except (OSError, subprocess.SubprocessError):
                self.skipTest("git not available")
            report = scan_path(folder)
            self.assertFalse(any(f["kind"] == "commit email" for f in report["findings"]))


if __name__ == "__main__":
    unittest.main()
