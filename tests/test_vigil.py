import json
from pathlib import Path
from vigil.cli import main
from vigil.scanner import scan_directory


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


def test_catches_silent_except_mutable_default_entropy_and_sarif(tmp_path: Path, capsys):
    tricky = tmp_path / "tricky.py"
    tricky.write_text(
        'TOKEN = "a9X4kLmQ8pZrT2vW7yB5nC1dF6hJ3sG0"\n'
        "def bad_fn(items=[]):\n"
        "    try:\n"
        "        return items.pop()\n"
        "    except Exception:\n"
        "        pass\n",
        encoding="utf-8",
    )
    findings = scan_directory(tmp_path)
    rules = {f.rule for f in findings}
    assert "high-entropy-secret" in rules
    assert "mutable-default-arg" in rules
    assert "silent-except" in rules

    assert main(["scan", str(tmp_path), "--format", "sarif"]) == 0
    sarif = json.loads(capsys.readouterr().out)
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) >= 3
