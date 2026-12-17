"""Unit tests for EL-6931 - a dedicated backup encryption key, decoupled from SECRETS_MASTER_KEY.

Covers utils/backup_crypto.py key selection on the real shared envelope, the
export policy in api/v2/project_backup.py and the worker taking its key from
the job payload.
"""
import importlib.util
import pathlib
import sys
import types

import pytest


PLUGIN_ROOT = pathlib.Path(__file__).resolve().parents[2]
UTILS_PATH = PLUGIN_ROOT / "utils"
PACKAGE = "_admin_utils_6931"

MASTER_A = b"master-key-of-environment-a-0000000000"
MASTER_B = b"master-key-of-environment-b-1111111111"
BACKUP_K1 = "shared-backup-key-one-aaaaaaaaaaaaaaaaaaaa"
BACKUP_K2 = "shared-backup-key-two-bbbbbbbbbbbbbbbbbbbb"
SHORT_KEY = "too-short"

PAYLOAD = b"--\n-- ELITEA project backup\n--\nINSERT INTO \"x\" VALUES (1);\n" * 50


def _find_artifact_crypto():
    for directory in (PLUGIN_ROOT, *PLUGIN_ROOT.parents):
        candidate = directory / "shared" / "tools" / "artifact_crypto.py"
        if candidate.is_file():
            try:
                import cryptography  # noqa: F401  pylint: disable=C0415,W0611
            except ImportError:
                return None
            return candidate
    return None


ARTIFACT_CRYPTO_PATH = _find_artifact_crypto()
pytestmark = pytest.mark.skipif(
    ARTIFACT_CRYPTO_PATH is None, reason="shared plugin or cryptography not available",
)


class Setup:
    """ tools.config of one environment """

    def __init__(self, master=None, backup=None, previous=None):
        self.SECRETS_MASTER_KEY = master.decode() if isinstance(master, bytes) else master  # pylint: disable=C0103
        self.BACKUP_ENCRYPTION_KEY = backup  # pylint: disable=C0103
        self.BACKUP_ENCRYPTION_KEY_PREVIOUS = previous  # pylint: disable=C0103


@pytest.fixture()
def crypto(monkeypatch):
    """ artifact_crypto and backup_crypto loaded against a switchable tools.config """
    logged = []
    pylon_tools = types.ModuleType("pylon.core.tools")
    pylon_tools.log = types.SimpleNamespace(
        info=lambda *a, **k: None, warning=lambda *a, **k: logged.append(a),
        error=lambda *a, **k: logged.append(a), exception=lambda *a, **k: logged.append(a),
    )
    tools = types.ModuleType("tools")
    tools.config = Setup()
    for name, module in (
            ("pylon", types.ModuleType("pylon")), ("pylon.core", types.ModuleType("pylon.core")),
            ("pylon.core.tools", pylon_tools), ("tools", tools),
    ):
        monkeypatch.setitem(sys.modules, name, module)
    #
    spec = importlib.util.spec_from_file_location("tools.artifact_crypto", ARTIFACT_CRYPTO_PATH)
    artifact_crypto = importlib.util.module_from_spec(spec)
    monkeypatch.setitem(sys.modules, spec.name, artifact_crypto)
    spec.loader.exec_module(artifact_crypto)
    tools.artifact_crypto = artifact_crypto
    #
    package = types.ModuleType(PACKAGE)
    package.__path__ = [str(UTILS_PATH)]
    monkeypatch.setitem(sys.modules, PACKAGE, package)
    spec = importlib.util.spec_from_file_location(PACKAGE + ".backup_crypto", UTILS_PATH / "backup_crypto.py")
    backup_crypto = importlib.util.module_from_spec(spec)
    monkeypatch.setitem(sys.modules, spec.name, backup_crypto)
    spec.loader.exec_module(backup_crypto)
    #
    def use(setup):
        tools.config = setup
    #
    return types.SimpleNamespace(bc=backup_crypto, ac=artifact_crypto, use=use, logged=logged)


def _export(crypto):
    key = crypto.bc.export_key()
    return b"".join(crypto.bc.iter_encrypt(iter([PAYLOAD]), key)), key


def _restore(crypto, data):
    key = crypto.bc.select_restore_key(data[:65536])
    return b"".join(crypto.bc.iter_decrypt(iter([data]), key))


def _as_bytes(value):
    return value.encode() if isinstance(value, str) else value


# ---------- AC-1: no backup key, behaviour unchanged ----------


def test_without_backup_key_export_uses_the_master_key(crypto):
    crypto.use(Setup(master=MASTER_A))
    assert crypto.bc.export_key() == MASTER_A


def test_without_backup_key_round_trip_on_the_same_setup(crypto):
    crypto.use(Setup(master=MASTER_A))
    data, _ = _export(crypto)
    assert _restore(crypto, data) == PAYLOAD


def test_empty_backup_key_counts_as_unset(crypto):
    crypto.use(Setup(master=MASTER_A, backup="", previous=""))
    assert crypto.bc.export_key() == MASTER_A
    assert crypto.bc.restore_keys() == [MASTER_A]


def test_no_key_at_all_exports_nothing_to_encrypt_with(crypto):
    crypto.use(Setup())
    assert crypto.bc.export_key() is None


# ---------- AC-2: backup key set, used for export ----------


def test_backup_key_is_used_for_export(crypto):
    crypto.use(Setup(master=MASTER_A, backup=BACKUP_K1))
    data, key = _export(crypto)
    assert key == _as_bytes(BACKUP_K1)
    header_key_id = crypto.bc.BACKUP_ENVELOPE.header_key_id(data[:65536])
    assert header_key_id == crypto.bc.key_id(_as_bytes(BACKUP_K1))
    assert header_key_id != crypto.bc.key_id(MASTER_A)


# ---------- AC-3: cross-environment restore ----------


def test_backup_restores_on_another_setup_with_the_same_backup_key(crypto):
    crypto.use(Setup(master=MASTER_A, backup=BACKUP_K1))
    data, _ = _export(crypto)
    crypto.use(Setup(master=MASTER_B, backup=BACKUP_K1))
    assert _restore(crypto, data) == PAYLOAD


# ---------- AC-4: old master-key backups still restore ----------


def test_master_key_backup_restores_after_backup_key_is_set(crypto):
    crypto.use(Setup(master=MASTER_A))
    data, _ = _export(crypto)
    crypto.use(Setup(master=MASTER_A, backup=BACKUP_K1))
    assert _restore(crypto, data) == PAYLOAD


# ---------- AC-5: rotation ----------


def test_rotated_key_restores_backups_of_the_previous_key(crypto):
    crypto.use(Setup(master=MASTER_A, backup=BACKUP_K1))
    data, _ = _export(crypto)
    crypto.use(Setup(master=MASTER_A, backup=BACKUP_K2, previous=BACKUP_K1))
    assert _restore(crypto, data) == PAYLOAD
    assert crypto.bc.export_key() == _as_bytes(BACKUP_K2)


def test_restore_candidates_are_ordered_and_deduplicated(crypto):
    crypto.use(Setup(master=MASTER_A, backup=BACKUP_K2, previous=BACKUP_K2))
    assert crypto.bc.restore_keys() == [_as_bytes(BACKUP_K2), MASTER_A]
    crypto.use(Setup(master=MASTER_A, backup=BACKUP_K2, previous=BACKUP_K1))
    assert crypto.bc.restore_keys() == [_as_bytes(BACKUP_K2), _as_bytes(BACKUP_K1), MASTER_A]


# ---------- AC-6: unknown key, missing key, weak key ----------


def test_backup_of_an_unknown_key_is_refused_without_leaking_keys(crypto):
    crypto.use(Setup(master=MASTER_A, backup=BACKUP_K1))
    data, _ = _export(crypto)
    crypto.use(Setup(master=MASTER_B, backup=BACKUP_K2))
    with pytest.raises(crypto.ac.EnvelopeKeyMismatch) as error:
        crypto.bc.select_restore_key(data[:65536])
    message = str(error.value)
    assert "different key" in message
    for secret in (BACKUP_K1, BACKUP_K2, MASTER_A.decode(), MASTER_B.decode(),
                   crypto.bc.key_id(_as_bytes(BACKUP_K1)), crypto.bc.key_id(MASTER_B)):
        assert secret not in message


def test_encrypted_backup_without_any_configured_key_is_refused(crypto):
    crypto.use(Setup(master=MASTER_A))
    data, _ = _export(crypto)
    crypto.use(Setup())
    with pytest.raises(ValueError) as error:
        crypto.bc.select_restore_key(data[:65536])
    assert "no backup encryption key is configured" in str(error.value)


def test_short_backup_key_is_refused_for_export(crypto):
    crypto.use(Setup(master=MASTER_A, backup=SHORT_KEY))
    with pytest.raises(crypto.bc.BackupKeyError) as error:
        crypto.bc.export_key()
    assert SHORT_KEY not in str(error.value)
    assert str(crypto.bc.MIN_KEY_LENGTH) in str(error.value)


def test_short_keys_are_skipped_for_restore_and_logged_by_name(crypto):
    crypto.use(Setup(master=MASTER_A, backup=SHORT_KEY, previous=SHORT_KEY + "x"))
    assert crypto.bc.restore_keys() == [MASTER_A]
    logged = " ".join(str(part) for entry in crypto.logged for part in entry)
    assert "BACKUP_ENCRYPTION_KEY" in logged
    assert SHORT_KEY not in logged


def test_malformed_header_is_an_integrity_error(crypto):
    crypto.use(Setup(master=MASTER_A, backup=BACKUP_K1))
    with pytest.raises(crypto.ac.EnvelopeIntegrityError):
        crypto.bc.select_restore_key(crypto.bc.ENVELOPE_MAGIC + b"\nnot json\n")


# ---------- AC-7: other encrypted data keeps the master key ----------


def test_master_key_accessor_is_unaffected_by_the_backup_key(crypto):
    crypto.use(Setup(master=MASTER_A, backup=BACKUP_K1))
    assert crypto.ac.configured_master_key() == MASTER_A


# ---------- AC-8: export policy ----------


@pytest.fixture()
def backup_api(monkeypatch):
    """ api/v2/project_backup.py with the endpoint stubs of the #7477 tests """
    sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
    try:
        import test_7477_skill_files_backup_api as api_tests  # pylint: disable=C0415
    finally:
        sys.path.pop(0)
    return api_tests.endpoints.__wrapped__(monkeypatch).backup


def test_required_policy_still_refuses_plain_export(backup_api, monkeypatch):
    monkeypatch.setattr(backup_api.backup_crypto, "export_key", lambda: _as_bytes(BACKUP_K1), raising=False)
    encrypt, key, error = backup_api.resolve_encryption("required", plain_requested=True)
    assert (encrypt, key) == (False, None)
    assert error == "unencrypted backups are not allowed on this setup"


def test_export_is_encrypted_with_the_export_key(backup_api, monkeypatch):
    monkeypatch.setattr(backup_api.backup_crypto, "export_key", lambda: _as_bytes(BACKUP_K1), raising=False)
    assert backup_api.resolve_encryption("required") == (True, _as_bytes(BACKUP_K1), None)


def test_weak_backup_key_fails_the_export(backup_api, monkeypatch):
    class BackupKeyError(ValueError):
        pass

    def weak():
        raise BackupKeyError("BACKUP_ENCRYPTION_KEY is shorter than 32 characters")

    monkeypatch.setattr(backup_api.backup_crypto, "BackupKeyError", BackupKeyError, raising=False)
    monkeypatch.setattr(backup_api.backup_crypto, "export_key", weak, raising=False)
    encrypt, key, error = backup_api.resolve_encryption("enabled")
    assert (encrypt, key) == (False, None)
    # A server misconfiguration: generic message and 5xx for the caller, detail only in the log
    assert "BACKUP_ENCRYPTION_KEY" not in error
    assert backup_api.error_status(error) == 500


def test_required_policy_without_any_key_names_the_backup_key(backup_api, monkeypatch):
    monkeypatch.setattr(backup_api.backup_crypto, "export_key", lambda: None, raising=False)
    encrypt, _, error = backup_api.resolve_encryption("required")
    assert encrypt is False
    assert "BACKUP_ENCRYPTION_KEY" in error


# ---------- AC-3/4/5: the worker decrypts with the key the API selected ----------


def test_worker_applies_the_job_with_the_payload_key(monkeypatch):
    restore_job_tests = pathlib.Path(__file__).resolve().parent / "test_restore_background_job.py"
    spec = importlib.util.spec_from_file_location("_6931_restore_job_tests", restore_job_tests)
    helpers = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(helpers)
    helpers._load_utils()  # pylint: disable=W0212
    #
    runner_spec = importlib.util.spec_from_file_location(
        helpers.PACKAGE + ".restore_runner", UTILS_PATH / "restore_runner.py",
    )
    runner = importlib.util.module_from_spec(runner_spec)
    monkeypatch.setitem(sys.modules, runner_spec.name, runner)
    runner_spec.loader.exec_module(runner)
    #
    used = {}

    class Store:
        def __init__(self, *args, **kwargs):
            pass

        def get(self, job_id):
            return {"id": job_id}

        def start(self, job_id):
            return True

        def finish(self, *args):
            used["finished"] = True

        def fail(self, *args):
            used["failed"] = args

    class Beat:
        def __init__(self, *args):
            pass

        def start(self):
            return self

        def stop(self):
            pass

    def apply_job(connection, job, spool_path, key, *args, **kwargs):
        used["key"] = key
        return {"ok": True}

    monkeypatch.setattr(runner.restore_jobs, "JobStore", Store)
    monkeypatch.setattr(runner, "Heartbeat", Beat)
    monkeypatch.setattr(runner, "_connect", lambda database: types.SimpleNamespace(close=lambda: None))
    monkeypatch.setattr(runner, "apply_job", apply_job)
    monkeypatch.setattr(runner, "remove_spool", lambda path: None)
    monkeypatch.setattr(runner.backup_crypto, "configured_master_key", lambda: MASTER_B)
    #
    status = runner.run_worker({
        "job_id": "j1", "spool_path": "/tmp/none", "database": {}, "job_schema": "centry",
        "settings": {"max_archive_bytes": 1, "lock_timeout": 1}, "backup_key": BACKUP_K1,
    }, None)
    assert status == 0 and used.get("finished")
    assert used["key"] == _as_bytes(BACKUP_K1)


def test_restore_with_only_a_short_backup_key_names_the_length_rule(crypto):
    crypto.use(Setup(master=MASTER_A))
    data, _ = _export(crypto)
    crypto.use(Setup(backup=SHORT_KEY))
    with pytest.raises(crypto.bc.BackupKeyError) as error:
        crypto.bc.select_restore_key(data[:65536])
    message = str(error.value)
    assert "BACKUP_ENCRYPTION_KEY" in message and str(crypto.bc.MIN_KEY_LENGTH) in message
    assert SHORT_KEY not in message


def test_short_backup_key_does_not_block_a_matching_master_key(crypto):
    crypto.use(Setup(master=MASTER_A))
    data, _ = _export(crypto)
    crypto.use(Setup(master=MASTER_A, backup=SHORT_KEY))
    assert _restore(crypto, data) == PAYLOAD


@pytest.mark.parametrize("backup", [None, BACKUP_K1], ids=["master key", "backup key"])
def test_key_selection_works_with_a_shared_plugin_without_header_key_id(crypto, monkeypatch, backup):
    crypto.use(Setup(master=MASTER_A, backup=backup))
    data, key = _export(crypto)
    # shared 0.69: neither the header reader nor the key policy exists yet
    for name in ("header_key_id", "select_key"):
        monkeypatch.delattr(crypto.ac.Envelope, name)
    for name in ("export_key", "restore_keys", "BackupKeyError"):
        monkeypatch.delattr(crypto.ac, name)
    crypto.use(Setup(master=MASTER_A, backup=BACKUP_K2, previous=backup))
    assert crypto.bc.select_restore_key(data[:65536]) == key
    crypto.use(Setup(master=MASTER_B, backup=BACKUP_K2))
    with pytest.raises(crypto.ac.EnvelopeKeyMismatch):
        crypto.bc.select_restore_key(data[:65536])


@pytest.mark.parametrize("unset", ["", None, "None"], ids=["empty", "missing", "yaml null as str"])
def test_unset_previous_key_is_optional(crypto, unset):
    crypto.use(Setup(master=MASTER_A, backup=BACKUP_K1, previous=unset))
    data, _ = _export(crypto)
    assert crypto.bc.restore_keys() == [_as_bytes(BACKUP_K1), MASTER_A]
    assert _restore(crypto, data) == PAYLOAD
    assert not crypto.logged


@pytest.mark.parametrize("delegate", [True, False], ids=["shared policy", "local fallback"])
def test_unset_previous_key_is_optional_in_both_code_paths(crypto, monkeypatch, delegate):
    if not delegate:
        for name in ("header_key_id", "select_key"):
            monkeypatch.delattr(crypto.ac.Envelope, name)
        for name in ("export_key", "restore_keys", "BackupKeyError"):
            monkeypatch.delattr(crypto.ac, name)
    crypto.use(Setup(master=MASTER_A, backup=BACKUP_K1, previous="None"))
    assert crypto.bc.restore_keys() == [_as_bytes(BACKUP_K1), MASTER_A]
