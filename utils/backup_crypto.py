#!/usr/bin/python3
# coding=utf-8

#   Copyright 2026 EPAM Systems
#
#   Licensed under the Apache License, Version 2.0 (the "License");
#   you may not use this file except in compliance with the License.
#   You may obtain a copy of the License at
#
#       http://www.apache.org/licenses/LICENSE-2.0
#
#   Unless required by applicable law or agreed to in writing, software
#   distributed under the License is distributed on an "AS IS" BASIS,
#   WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
#   See the License for the specific language governing permissions and
#   limitations under the License.

""" Authenticated encryption for project backup artifacts

A backup is wrapped in the shared AES-256-GCM envelope (tools.artifact_crypto)
keyed from BACKUP_ENCRYPTION_KEY, or from SECRETS_MASTER_KEY when no backup key
is set. Setups sharing a backup key can restore each other's backups. Restore
picks the key whose fingerprint the envelope header names: the backup key, the
previous backup key (rotation) or the master key (older backups). It accepts
platform-produced artifacts only: a hand-written .sql file carries no valid tag
and is refused before a single statement is parsed.

The magic and HKDF info strings below are part of the on-disk format: changing
them makes every existing backup unreadable.
"""

from pylon.core.tools import log  # pylint: disable=E0611,E0401

from tools import artifact_crypto  # pylint: disable=E0401


ENVELOPE_MAGIC = b"ELITEA-BACKUP-ENC/1"
ENVELOPE_SUFFIX = artifact_crypto.ENVELOPE_SUFFIX
ENVELOPE_MIMETYPE = artifact_crypto.ENVELOPE_MIMETYPE

CIPHER = artifact_crypto.CIPHER
KDF = artifact_crypto.KDF

KEY_INFO = b"elitea-project-backup/v1/aes-256-gcm"
KEY_ID_INFO = b"elitea-project-backup/v1/key-id"

FRAME_SIZE = artifact_crypto.FRAME_SIZE
MAX_FRAME_SIZE = artifact_crypto.MAX_FRAME_SIZE

POLICY_DISABLED = artifact_crypto.POLICY_DISABLED
POLICY_ENABLED = artifact_crypto.POLICY_ENABLED
POLICY_REQUIRED = artifact_crypto.POLICY_REQUIRED
POLICIES = artifact_crypto.POLICIES

CONFIG_KEY = "backup_encryption"

BACKUP_ENVELOPE = artifact_crypto.Envelope(ENVELOPE_MAGIC, KEY_INFO, KEY_ID_INFO, "backup")

configured_master_key = artifact_crypto.configured_master_key

key_id = BACKUP_ENVELOPE.key_id
is_encrypted = BACKUP_ENVELOPE.is_encrypted
iter_encrypt = BACKUP_ENVELOPE.iter_encrypt
iter_decrypt = BACKUP_ENVELOPE.iter_decrypt
wrap_decrypt = BACKUP_ENVELOPE.wrap_decrypt

MIN_KEY_LENGTH = 32
BACKUP_KEY_NAMES = ("BACKUP_ENCRYPTION_KEY", "BACKUP_ENCRYPTION_KEY_PREVIOUS")


class _LocalBackupKeyError(ValueError):
    """ A backup key is configured but can not be used """


# The key policy lives in the shared plugin (also used by chat export); the
# copy below only serves a shared plugin older than it
BackupKeyError = getattr(artifact_crypto, "BackupKeyError", _LocalBackupKeyError)


def _configured_key(name):
    """ A backup key from the config as bytes, None when unset """
    from tools import config as pylon_config  # pylint: disable=E0401,C0415
    #
    value = getattr(pylon_config, name, None)
    # An unquoted empty YAML value reaches the config as None, which its "str" type turns into "None"
    if not value or value == "None":
        return None
    return value if isinstance(value, bytes) else str(value).encode("utf-8")


def _weak_key_message(name):
    return "{} is shorter than {} characters".format(name, MIN_KEY_LENGTH)


def export_key():
    """ The key new backups are encrypted with, None when the setup has none """
    shared_export_key = getattr(artifact_crypto, "export_key", None)
    if shared_export_key is not None:
        return shared_export_key()
    name = BACKUP_KEY_NAMES[0]
    key = _configured_key(name)
    if key is None:
        return configured_master_key()
    # No fallback to the master key: the backup would silently stop being portable
    if len(key) < MIN_KEY_LENGTH:
        raise BackupKeyError(_weak_key_message(name) + ", backups can not be encrypted")
    return key


def _weak_backup_keys():
    """ Names of the backup keys that are set but too short to use """
    return [
        name for name in BACKUP_KEY_NAMES
        if _configured_key(name) is not None and len(_configured_key(name)) < MIN_KEY_LENGTH
    ]


def restore_keys():
    """ Keys a backup may have been encrypted with, in order of preference """
    shared_restore_keys = getattr(artifact_crypto, "restore_keys", None)
    if shared_restore_keys is not None:
        return shared_restore_keys()
    weak = _weak_backup_keys()
    keys = []
    for name in BACKUP_KEY_NAMES:
        if name in weak:
            log.error("backup_crypto: %s, ignored for restore", _weak_key_message(name))
            continue
        keys.append(_configured_key(name))
    keys.append(configured_master_key())
    #
    unique = []
    for key in keys:
        if key is not None and key not in unique:
            unique.append(key)
    return unique


def _key_matches(key, head):
    """ Whether the header names this key; for a shared plugin without header_key_id

    iter_decrypt compares the header fingerprint before it decrypts a frame, so
    a mismatch is the only error that means "another key". Any other error is
    reported again, with its own message, when the head is inspected.
    """
    try:
        next(iter_decrypt(iter([head]), key), None)
    except artifact_crypto.EnvelopeKeyMismatch:
        return False
    except ValueError:
        return True
    return True


def select_restore_key(head):
    """ The configured key an encrypted backup was made with, read from its header """
    shared_select_key = getattr(BACKUP_ENVELOPE, "select_key", None)
    if shared_select_key is not None:
        return shared_select_key(head)
    keys = restore_keys()
    header_key_id = getattr(BACKUP_ENVELOPE, "header_key_id", None)
    if header_key_id is not None:
        fingerprint = header_key_id(head)
        matches = lambda key: key_id(key) == fingerprint  # pylint: disable=C3001
    else:
        matches = lambda key: _key_matches(key, head)  # pylint: disable=C3001
    #
    for key in keys:
        if matches(key):
            return key
    #
    # A key that is set but unusable is the likely cause, not a missing or different key
    weak = _weak_backup_keys()
    if weak:
        raise BackupKeyError(_weak_key_message(weak[0]) + ", it can not be used for restore")
    if not keys:
        raise ValueError("this backup is encrypted but no backup encryption key is configured on this setup")
    #
    raise artifact_crypto.EnvelopeKeyMismatch(
        "this backup was encrypted with a different key; set BACKUP_ENCRYPTION_KEY "
        "(or BACKUP_ENCRYPTION_KEY_PREVIOUS) to the backup key of the source setup"
    )


def resolve_policy(config):
    """ Read the encryption policy out of the plugin descriptor config """
    return artifact_crypto.resolve_policy(config, CONFIG_KEY)


def handler_policy(handler):
    """ Encryption policy for an API mode handler """
    module = getattr(handler, "module", None)
    descriptor = getattr(module, "descriptor", None)
    return resolve_policy(getattr(descriptor, "config", None))
