"""EL-8060: provisioning turns the audit schedules on, but never against lifecycle_audit.enabled = false."""
import contextlib
import importlib.util
import pathlib
import sys
import types
from unittest import mock

import pytest

PLUGIN_ROOT = pathlib.Path(__file__).resolve().parents[2]
NAMES = ["lifecycle_audit_ensure_partitions", "lifecycle_audit_apply_retention"]


@pytest.fixture()
def audit(monkeypatch):
    def passthrough(*_args, **_kwargs):
        return lambda function: function

    tools = types.ModuleType("tools")
    tools.context, tools.log = mock.MagicMock(), mock.MagicMock()
    tools.config = types.SimpleNamespace(POSTGRES_SCHEMA="centry")
    tools.web = types.SimpleNamespace(method=passthrough, init=passthrough, deinit=passthrough)
    store = mock.MagicMock()
    store.wrong_bounds.return_value = {}
    store.ensure_schema.return_value = ["partition"]
    utils = types.ModuleType("admin8060.utils")
    utils.lifecycle_audit = types.SimpleNamespace(store=store)
    for name, module in {
            "tools": tools, "flask": types.ModuleType("flask"), "admin8060": types.ModuleType("admin8060"),
            "admin8060.methods": types.ModuleType("admin8060.methods"), "admin8060.utils": utils,
    }.items():
        module.__path__ = []
        monkeypatch.setitem(sys.modules, name, module)
    spec = importlib.util.spec_from_file_location(
        "admin8060.methods.lifecycle_audit", PLUGIN_ROOT / "methods" / "lifecycle_audit.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    monkeypatch.setattr(module, "_raw_connection", lambda: contextlib.nullcontext(mock.MagicMock()))

    def build(enabled):
        plugin = module.Method()
        plugin.store = store
        plugin.lifecycle_audit_config = dict(module.DEFAULTS, enabled=enabled)
        plugin.context = mock.MagicMock()
        return plugin, plugin.context.rpc_manager.timeout.return_value

    return build


def test_enabled_audit_registers_and_activates_both_schedules(audit):
    plugin, rpc = audit(enabled=True)
    assert plugin.lifecycle_audit_provision()["schedules_activated"] is True
    assert [call.args[0]["name"] for call in rpc.scheduling_create_if_not_exists.call_args_list] == NAMES
    assert rpc.scheduling_update_schedule.call_args_list == [mock.call(name=name, active=True) for name in NAMES]


def test_disabled_audit_still_provisions_storage_but_leaves_schedules_alone(audit):
    plugin, rpc = audit(enabled=False)
    result = plugin.lifecycle_audit_provision()
    assert result["created"] == ["partition"] and result["schedules_activated"] is False
    assert rpc.mock_calls == []


def test_disabled_audit_registers_no_schedules_at_startup(audit):
    plugin, rpc = audit(enabled=False)
    plugin.lifecycle_audit_register_schedules()
    assert rpc.mock_calls == []


@pytest.mark.parametrize("enabled", [True, False])
def test_scheduled_jobs_touch_the_storage_only_while_enabled(audit, enabled):
    plugin, _ = audit(enabled=enabled)
    plugin.lifecycle_audit_ensure_partitions()
    plugin.lifecycle_audit_apply_retention()
    assert plugin.store.ensure_lookahead.called is enabled
    assert plugin.store.apply_retention.called is enabled
