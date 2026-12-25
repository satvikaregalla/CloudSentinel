"""Checks the local environment. Makes no AWS calls."""
import sys
from importlib.metadata import PackageNotFoundError, version

ok = sys.version_info >= (3, 12)
print(f"Python {sys.version.split()[0]}: {'OK' if ok else 'FAIL (need 3.12+)'}")

in_venv = sys.prefix != sys.base_prefix
print(f"Virtual environment: {'OK' if in_venv else 'FAIL'}")
ok = ok and in_venv

for name in ("boto3", "streamlit", "pytest"):
    try:
        print(f"{name} {version(name)}: OK")
    except PackageNotFoundError:
        print(f"{name}: FAIL (not installed)")
        ok = False

print("RESULT: PASS" if ok else "RESULT: FAIL")
sys.exit(0 if ok else 1)
