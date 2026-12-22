"""EL-8060: pylon collects @web.rpc from rpc/ only, so one declared elsewhere is silently never registered."""
import ast
import pathlib

PLUGIN_ROOT = pathlib.Path(__file__).resolve().parents[2]


def _rpc_names(path):
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if not isinstance(node, ast.FunctionDef):
            continue
        for item in node.decorator_list:
            if isinstance(item, ast.Call) and ast.unparse(item.func) == "web.rpc":
                yield item.args[0].value if item.args else node.name


def test_no_rpc_is_declared_in_methods():
    misplaced = {path.name: names for path in (PLUGIN_ROOT / "methods").glob("*.py") if (names := list(_rpc_names(path)))}
    assert misplaced == {}


def test_every_lifecycle_audit_schedule_calls_a_registered_rpc():
    tree = ast.parse((PLUGIN_ROOT / "methods" / "lifecycle_audit.py").read_text(encoding="utf-8"))
    schedules = next(
        ast.literal_eval(node.value) for node in tree.body
        if isinstance(node, ast.Assign) and node.targets[0].id == "SCHEDULES"
    )
    registered = {name for path in (PLUGIN_ROOT / "rpc").glob("*.py") for name in _rpc_names(path)}
    assert {rpc_func for _, _, rpc_func in schedules} <= registered
