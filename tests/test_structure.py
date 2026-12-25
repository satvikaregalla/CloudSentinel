from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_expected_folders_exist():
    for name in ("src/cloudsentinel", "scripts", "dashboard", "infrastructure", "docs"):
        assert (ROOT / name).is_dir(), name


def test_secrets_are_ignored():
    rules = (ROOT / ".gitignore").read_text().splitlines()
    for rule in (".env", ".venv/", ".aws/"):
        assert rule in rules
