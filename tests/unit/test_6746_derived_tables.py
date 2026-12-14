"""#6746 - the description check's result tables are derived data: no backup carries them, and a migration proposal
compares them like any declared table."""
import importlib.util
import pathlib
import types

import pytest


def test_no_backup_carries_the_result_tables(monkeypatch):
    spec = importlib.util.spec_from_file_location(
        'derived_tables_tests_for_6746', pathlib.Path(__file__).parent / 'test_6748_derived_tables.py')
    derived = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(derived)
    monkeypatch.setattr(derived.pb, 'list_tables', lambda cursor, schema: [
        'entity_discovery_checks', 'entity_discovery_fills', 'skills'])

    class Chosen(Exception):
        pass

    def chosen(tables, edges):
        raise Chosen(tables)

    monkeypatch.setattr(derived.pb, '_dbapi_connection', lambda raw: types.SimpleNamespace(cursor=derived.contextlib.nullcontext))
    monkeypatch.setattr(derived.pb, '_foreign_key_edges', lambda cursor, schema: [])
    monkeypatch.setattr(derived.pb, '_exclude_orphaned_children', lambda tables, edges, excluded: None)
    monkeypatch.setattr(derived.pb, 'order_tables', chosen)

    with pytest.raises(Chosen) as stopped:
        list(derived.pb.iter_project_backup_sql(object(), 2, 'p_2', safe_mode=False))

    assert stopped.value.args[0] == ['skills']


def test_a_migration_proposal_compares_the_result_tables_like_any_declared_table():
    """Hidden from the comparison, a table the metadata declares would be proposed for creation in every project."""
    spec = importlib.util.spec_from_file_location(
        'derived_tables_tests_for_6746_proposal', pathlib.Path(__file__).parent / 'test_6748_derived_tables.py')
    derived = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(derived)

    assert not {'entity_discovery_checks', 'entity_discovery_fills'} & set(derived.pb.DERIVED_TABLES)
