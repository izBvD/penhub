"""
Test that the operator-scripts download ZIP bundles all client scripts
listed in ``collector.api.toolbox._SCRIPT_FILES``.
"""

import io
import zipfile


def test_scripts_zip_includes_all_client_scripts(auth_client):
    from collector.api.toolbox import _SCRIPT_FILES

    r = auth_client.get("/api/toolbox/scripts")
    assert r.status_code == 200
    names = zipfile.ZipFile(io.BytesIO(r.content)).namelist()
    assert set(names) == set(_SCRIPT_FILES)
