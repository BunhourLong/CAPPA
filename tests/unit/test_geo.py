from __future__ import annotations

import pytest

from src.core import geo


@pytest.fixture(autouse=True)
def clear_reader_cache():
    geo.get_geoip_reader.cache_clear()
    yield
    geo.get_geoip_reader.cache_clear()


def test_missing_database_logs_warning_once(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(geo, "DEFAULT_GEOIP_DB_PATHS", (str(tmp_path / "missing.mmdb"),))

    assert geo.lookup_ip_location("8.8.8.8") is None
    assert geo.lookup_ip_location("1.1.1.1") is None

    lines = capsys.readouterr().out.splitlines()
    assert len(lines) == 1
    assert "GeoLite reader unavailable" in lines[0]
