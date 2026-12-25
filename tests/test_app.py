import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "src"), str(ROOT / "scripts")]
from cloudsentinel import handler  # noqa: E402
from cloudsentinel.core import process  # noqa: E402
from cloudsentinel.store import LocalStore  # noqa: E402
from simulate import event, scenarios  # noqa: E402


@pytest.fixture
def store(tmp_path):
    return LocalStore(tmp_path / "data.json")


def run(e, store, sent=None):
    return process(e, store, (sent if sent is not None else []).append)


@pytest.mark.parametrize("name,source,severity", [
    ("DescribeThing", "ec2", "None"), ("AttachUserPolicy", "iam", "High"),
    ("AuthorizeSecurityGroupIngress", "ec2", "Medium"), ("StopLogging", "cloudtrail", "Critical")])
def test_rules(store, name, source, severity):
    assert run(event(name, source), store)["severity"] == severity


def test_root(store):
    assert run(event("ListUsers", "iam", kind="Root"), store)["severity"] == "High"


def test_repeated_failures(store):
    fail = {"responseElements": {"ConsoleLogin": "Failure"}}
    results = [run(event("ConsoleLogin", "signin", m, **fail), store) for m in (30, 3, 2, 1)]
    assert [r["severity"] for r in results] == ["Low", "Low", "Low", "High"]


def test_duplicate_alerts_once(store):
    e, sent = event("StopLogging", "cloudtrail"), []
    run(e, store, sent)
    run(e, store, sent)
    assert len(store.all()) == 1 and len(sent) == 1


def test_sns_failure_then_retry(store):
    e, sent = event("StopLogging", "cloudtrail"), []

    def broken(item):
        raise RuntimeError("SNS down")

    with pytest.raises(RuntimeError):
        process(e, store, broken)
    assert run(e, store, sent)["notified"] and len(sent) == 1


def test_database_failure_is_raised(store, monkeypatch):
    def broken(item):
        raise RuntimeError("write failed")

    monkeypatch.setattr(store, "put_new", broken)
    with pytest.raises(RuntimeError):
        run(event("StopLogging", "cloudtrail"), store)


@pytest.mark.parametrize("bad", [None, {}, {"detail": "x"}, {"detail": {"eventID": "1"}}])
def test_invalid_events(monkeypatch, bad):
    monkeypatch.setenv("TABLE_NAME", "unused")
    monkeypatch.setattr(handler, "DynamoStore", lambda name: None)
    assert handler.lambda_handler(bad, None) == {"status": "rejected"}


def test_dashboard_loads_and_filters(store, monkeypatch):
    from streamlit.testing.v1 import AppTest
    for e in scenarios():
        run(e, store)
    monkeypatch.setenv("LOCAL_DATA", str(store.path))
    monkeypatch.delenv("TABLE_NAME", raising=False)
    monkeypatch.delenv("DASHBOARD_PASSWORD", raising=False)
    app = AppTest.from_file(str(ROOT / "dashboard" / "app.py"), default_timeout=30).run()
    assert not app.exception and app.metric[0].value == "8"
    app.sidebar.multiselect[0].select("Critical").run()
    assert not app.exception and app.metric[0].value == "1"
