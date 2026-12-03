"""Drives every dashboard page headlessly with Streamlit's AppTest."""
import pytest
from streamlit.testing.v1 import AppTest

from utils import config as C
from utils import models

READY = [k for k in models.SPECS if models.status(k)[0]]
pytestmark = pytest.mark.skipif(not READY, reason="no trained models")
PAGES = sorted(p.name for p in (C.ROOT / "views").glob("*.py"))


def app(page=None):
    at = AppTest.from_file(str(C.ROOT / "app.py"), default_timeout=300)
    at.run()
    if page:
        at.switch_page(f"views/{page}").run()
    return at


def ok(at):
    assert not at.exception, [e.value for e in at.exception]
    assert not at.error or "ATTACK" in at.error[0].value, [e.value for e in at.error]


def click(at, label):
    next(b for b in at.button if b.label.startswith(label)).click().run()
    ok(at)


@pytest.mark.parametrize("page", PAGES)
def test_page_loads_without_data(page):
    ok(app(page))


@pytest.mark.parametrize("key", READY)
def test_detection_then_dependent_pages(key):
    at = app("3_detection.py")
    at.selectbox(key="w_model").select(key).run()
    click(at, "Run detection")
    assert len(at.session_state["run"]["results"]) == 22544
    for page in ("1_overview.py", "5_alerts.py", "6_analytics.py"):
        at.switch_page(f"views/{page}").run()
        ok(at)


@pytest.mark.parametrize("key", READY)
def test_manual_and_evaluation(key):
    at = app("4_manual.py")
    at.selectbox(key="w_model").select(key).run()
    next(s for s in at.selectbox if s.label == "Example").select("DoS (neptune)").run()
    click(at, "Classify")
    assert any("ATTACK" in m.value or "NORMAL" in m.value for m in [*at.error, *at.success])
    at = app("7_evaluation.py")
    at.selectbox(key="w_model").select(key).run()
    click(at, "Evaluate")


def test_comparison():
    at = app("3_detection.py")
    click(at, "Run detection")
    at.switch_page("views/6_analytics.py").run()
    for task in ("binary", "multiclass"):
        at.radio[0].set_value(task).run()
        if any(models.SPECS[k].task == task for k in READY):
            click(at, "Compare")


def test_dataset_choice_survives_page_changes():
    at = app("2_dataset.py")
    at.selectbox[0].select("KDDTest-21 (official hard test set)").run()
    at.switch_page("views/3_detection.py").run()
    ok(at)
    assert at.session_state["dataset"].name == "KDDTest-21.txt"
