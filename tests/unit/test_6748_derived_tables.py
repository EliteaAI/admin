"""#6748 - the capability vector table is derived data: no backup carries it and no migration proposal drops it."""
import ast
import contextlib
import importlib.util
import pathlib
import sys
import textwrap
import types

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[2]


def _load_project_backup():
    if "pylon.core.tools" not in sys.modules:
        tools = types.ModuleType("pylon.core.tools")
        tools.log = types.SimpleNamespace(info=lambda *a, **k: None, warning=lambda *a, **k: None,
                                          error=lambda *a, **k: None, exception=lambda *a, **k: None)
        sys.modules.setdefault("pylon", types.ModuleType("pylon"))
        sys.modules.setdefault("pylon.core", types.ModuleType("pylon.core"))
        sys.modules["pylon.core.tools"] = tools
    package = types.ModuleType("_admin_utils_6748")
    package.__path__ = [str(ROOT / "utils")]
    sys.modules[package.__name__] = package
    spec = importlib.util.spec_from_file_location(f"{package.__name__}.project_backup", ROOT / "utils/project_backup.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


pb = _load_project_backup()


class TablesChosen(Exception):
    """Raised in place of the export once the tables to export are known."""


def exported_tables(monkeypatch, **options):
    @contextlib.contextmanager
    def cursor():
        yield object()

    def chosen(tables, edges):
        raise TablesChosen(tables)

    monkeypatch.setattr(pb, "_dbapi_connection", lambda raw: types.SimpleNamespace(cursor=cursor))
    monkeypatch.setattr(pb, "list_tables", lambda cursor, schema: ["capability_vectors", "role", "skills"])
    monkeypatch.setattr(pb, "_foreign_key_edges", lambda cursor, schema: [])
    monkeypatch.setattr(pb, "_exclude_orphaned_children", lambda tables, edges, excluded: None)
    monkeypatch.setattr(pb, "order_tables", chosen)
    with pytest.raises(TablesChosen) as stopped:
        list(pb.iter_project_backup_sql(object(), 2, "p_2", **options))
    return stopped.value.args[0]


@pytest.mark.parametrize("options, tables", [
    ({"safe_mode": True}, ["skills"]),
    ({"safe_mode": False}, ["role", "skills"]),
    ({"safe_mode": True, "included_tables": ("capability_vectors", "role")}, ["role", "skills"]),
], ids=["safe backup", "full backup", "asked for by name"])
def test_no_backup_carries_the_vector_table(monkeypatch, options, tables):
    assert exported_tables(monkeypatch, **options) == tables


def test_a_backup_that_holds_the_table_is_not_refused_at_restore():
    assert "capability_vectors" not in pb.SAFE_MODE_EXCLUDED_TABLES


def test_the_migration_proposal_does_not_see_the_vector_table():
    tree = ast.parse((ROOT / "tasks/db_tasks.py").read_text())
    name_filter = next(node for node in ast.walk(tree)
                       if isinstance(node, ast.FunctionDef) and node.name == "_project_schema_name")
    namespace = {"project_schema": "p_2", "schema_tables": types.SimpleNamespace(DERIVED_TABLES=pb.DERIVED_TABLES)}
    exec(compile(textwrap.dedent(ast.unparse(name_filter)), "db_tasks.py", "exec"), namespace)  # pylint: disable=W0122
    included = namespace["_project_schema_name"]

    assert included("capability_vectors", "table", {}) is False
    assert included("skills", "table", {}) is True
    assert (included("p_2", "schema", {}), included("p_3", "schema", {})) == (True, False)
