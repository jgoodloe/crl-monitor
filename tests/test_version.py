"""The running version is surfaced to users: as a badge on the page (rendered
server-side from __version__, the single source of truth) and as a field on the
public /api/status health endpoint for programmatic checks.
"""
import os
import sys
import importlib.util

import pytest

APP_PATH = os.path.join(os.path.dirname(__file__), "..", "app", "app.py")


@pytest.fixture(scope="module")
def m(tmp_path_factory):
    """Import app.py against a throwaway database (open mode via conftest).

    Register the module in sys.modules before executing it so Flask(__name__)
    resolves its root_path from the module's __file__ and finds the templates
    directory — the normal import path does this; raw importlib loading does not.
    """
    d = tmp_path_factory.mktemp("version")
    os.environ["DATA_DIR"] = str(d)
    os.environ["DB_PATH"] = str(d / "test.db")
    os.environ["TRUSTED_PROXY_HOPS"] = "0"
    name = "crl_app_version_test"
    spec = importlib.util.spec_from_file_location(name, APP_PATH)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def test_status_endpoint_reports_version(m):
    r = m.app.test_client().get("/api/status")
    assert r.status_code == 200
    assert r.get_json().get("version") == m.__version__


def test_index_page_shows_running_version(m):
    html = m.app.test_client().get("/").get_data(as_text=True)
    # The header badge renders the running version straight from __version__.
    assert f"v{m.__version__}" in html
    assert 'id="appVersion"' in html
