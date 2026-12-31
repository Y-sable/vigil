from pathlib import Path
from sable_audit.cli import main
from sable_audit.scanner import scan_directory


def test_catches_fake_test_stub_and_secret(tmp_path: Path):
    bad = tmp_path / "test_bad.py"
    bad.write_text(
        'API_KEY = "AKIA1234567890ABCDEF"\n'
        "def helper():\n"
        "    pass\n"
        "def test_empty():\n"
        "    x = 1 + 1\n"
        "def test_trivial():\n"
        "    assert True\n",
        encoding="utf-8",
    )
    findings = scan_directory(tmp_path)
    rules = {f.rule for f in findings}
    assert "secret-leak" in rules
    assert "empty-stub" in rules
    assert "assertionless-test" in rules
    assert "trivial-assert" in rules
    assert main(["scan", str(tmp_path), "--strict"]) == 1


def test_clean_repo_passes(tmp_path: Path):
    good = tmp_path / "test_good.py"
    good.write_text(
        "def add(a: int, b: int) -> int:\n"
        "    return a + b\n\n"
        "def test_add():\n"
        "    assert add(2, 3) == 5\n",
        encoding="utf-8",
    )
    assert scan_directory(tmp_path) == []
    assert main(["scan", str(tmp_path), "--strict"]) == 0
