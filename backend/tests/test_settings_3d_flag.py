"""Regression test verifying the experimental 3D layer view flag is registered in backend settings."""
from __future__ import annotations

import pytest

from app.domain.settings import (
    SETTINGS_REGISTRY,
    SettingValidationError,
    _validate_value,
)


def test_experimental_3d_layer_view_setting_registered() -> None:
    defn = SETTINGS_REGISTRY.get("visualization.experimental_3d_layer_view")
    assert defn is not None
    assert defn.section == "visualization"
    assert defn.value_type == "bool"
    assert defn.default_value is True
    assert "installation" in defn.editable_scopes
    assert "user" in defn.editable_scopes
    assert "workspace" in defn.editable_scopes
    assert "project" in defn.editable_scopes
    assert _validate_value(defn, False) is False
    assert _validate_value(defn, True) is True
    with pytest.raises(SettingValidationError):
        _validate_value(defn, "yes")
