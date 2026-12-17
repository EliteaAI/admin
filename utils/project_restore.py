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

""" Project restore: apply a backup produced by project_backup """

import re
import json
import time

import psycopg2  # pylint: disable=E0401

from pylon.core.tools import log  # pylint: disable=E0611,E0401

from .project_backup import SAFE_MODE_EXCLUDED_TABLES, DATA_TYPE_SQL, DATA_TYPE_JOINS
from .chat_backup import CHAT_BACKUP_TABLES, CHATS_NONE, CHATS_WITH_ATTACHMENTS, CHAT_OPTIONS
from . import chat_restore
from . import entity_restore
from .skill_files_backup import SKILL_FILES_TABLE, SKILL_FILE_WRITE_LOCK


KIND_SAFE = "safe"
KIND_PG_DUMP = "pg_dump"

HEADER_MARKER = "-- ELITEA project backup"
PG_DUMP_MARKERS = (
    "-- PostgreSQL database dump",
    "SET statement_timeout",
    "pg_dump version",
)

HEADER_SCAN_BYTES = 262144
MAX_STATEMENT_BYTES = 67108864

# The first bytes a client sends to read what a file carries: enough for the
# envelope header and its first frame, which holds the backup header
INSPECT_BYTES = 1048576 + 16384

LOCK_ERROR = "the project is in use and its tables could not be locked; retry the restore later"

HEADER_LINE_RE = re.compile(r"^--\s*([a-z_]+):(.*)$")

INSERT_RE = re.compile(
    r'^insert\s+into\s+(?:"([^"]+)"|([a-z_][0-9a-z_$]*))', re.IGNORECASE | re.DOTALL
)
# Anchors the exact shape emitted by project_backup._iter_table_sql's setval
# line: SELECT setval(pg_get_serial_sequence('"table"', 'col'),
# GREATEST((SELECT COALESCE(MAX("col"), 0) FROM "table"), 1), true);
# Groups: 1/4 = table (sequence arg / FROM target), 2/3 = column (sequence
# arg / MAX() target) - classify_statement checks both pairs agree so the
# subquery can't be pointed at a different table/column than declared.
SETVAL_RE = re.compile(
    r"^select\s+setval\s*\(\s*pg_get_serial_sequence\s*\(\s*'\"([^'\"]+)\"'\s*,"
    r"\s*'([^']+)'\s*\)\s*,\s*greatest\s*\(\s*\(\s*select\s+coalesce\s*\(\s*max\s*\("
    r"\"([^'\"]+)\"\s*\)\s*,\s*0\s*\)\s+from\s+\"([^'\"]+)\"\s*\)\s*,\s*1\s*\)\s*,"
    r"\s*true\s*\)\s*;?\s*$",
    re.IGNORECASE | re.DOTALL,
)
# The shape project_backup._iter_table_sql emits: a quoted table, a quoted
# column list and FROM stdin. The statement itself is never executed: the
# rows are loaded by a COPY the restore builds, into a table of its own.
COPY_RE = re.compile(
    r'^copy\s+"((?:[^"]|"")+)"\s*\(\s*"(?:[^"]|"")*"(?:\s*,\s*"(?:[^"]|"")*")*\s*\)'
    r'\s+from\s+stdin\s*$',
    re.IGNORECASE,
)
# What switches the statement splitter to reading COPY data
COPY_START_RE = re.compile(r"^copy\s.*\sfrom\s+stdin\s*$", re.IGNORECASE | re.DOTALL)
TRANSACTION_RE = re.compile(
    r"^(begin|commit|rollback|start\s+transaction|end)\b", re.IGNORECASE
)
SET_RE = re.compile(r"^set\s+", re.IGNORECASE)
# The tail of a generated INSERT: a double-quoted column list, VALUES, then the
# value tuples (project_backup._make_insert), optionally ON CONFLICT DO NOTHING.
INSERT_TAIL_RE = re.compile(
    r'^\s*\(\s*"(?:[^"]|"")*"(?:\s*,\s*"(?:[^"]|"")*")*\s*\)\s*values\b(.*)$',
    re.IGNORECASE | re.DOTALL,
)
INSERT_SUFFIX_RE = re.compile(
    r"(?:\s*on\s+conflict\s+do\s+nothing)?\s*;?\s*$", re.IGNORECASE
)
# Characters at the end of an INSERT tail the suffix is looked for in
INSERT_SUFFIX_SCAN = 4096
# Value grammar of project_backup._literal (psycopg2 mogrify output): tuple
# punctuation, NULL/TRUE/FALSE, numbers, quoted strings ('' doubling, E''
# backslash escapes) and ::type casts. Identifiers, operators and function
# calls have no token here, so a subquery can not be expressed at all.
VALUE_TOKEN_RE = re.compile(
    r"\s+"
    r"|[(),]"
    r"|null|true|false"
    r"|[+-]?(?:\d+\.?\d*|\.\d+)(?:e[+-]?\d+)?"
    r"|e'(?:[^'\\]|''|\\.)*'"
    r"|'(?:[^']|'')*'"
    r"|::\s*[a-z_][0-9a-z_]*(?:\s+[a-z_][0-9a-z_]*)*(?:\s*\[\s*\])*",
    re.IGNORECASE,
)
NULL_VALUE_RE = re.compile(r"\bnull\b", re.IGNORECASE)
# A value slot holding no value, with or without the cast psycopg2 may append
NULL_SLOT_RE = re.compile(r"^null(?:\s*::[^,)]*)?$", re.IGNORECASE)

# The schema a pg_dump artifact rebuilds, in order of confidence
CREATE_SCHEMA_RE = re.compile(
    r'^\s*create\s+schema\s+(?:if\s+not\s+exists\s+)?(?:"([^"]+)"|([a-z_][0-9a-z_$]*))',
    re.IGNORECASE | re.MULTILINE,
)
SCHEMA_COMMENT_RE = re.compile(
    r'^--\s*Name:\s*"?([^";]+?)"?;\s*Type:\s*SCHEMA\b', re.IGNORECASE | re.MULTILINE,
)
QUALIFIED_TABLE_RE = re.compile(
    r'^\s*create\s+table\s+(?:"([^"]+)"|([a-z_][0-9a-z_$]*))\s*\.',
    re.IGNORECASE | re.MULTILINE,
)

# Lines a pg_dump preamble is made of, and the SET among them whose parameter
# has to be known to the target server
PREAMBLE_SET_RE = re.compile(rb"^\s*set\s+([a-z_][0-9a-z_.]*)\s*(?:=|to\s)", re.IGNORECASE)
PREAMBLE_LINE_RE = re.compile(
    rb"^\s*(?:--.*|\\[a-z].*|set\s.*|select\s+pg_catalog\.set_config\s*\(.*)?\s*$",
    re.IGNORECASE,
)

STATEMENT_INSERT = "insert"
STATEMENT_COPY = "copy"
STATEMENT_SETVAL = "setval"
STATEMENT_TRANSACTION = "transaction"
STATEMENT_SET = "set"
STATEMENT_UNSUPPORTED = "unsupported"

# A safe backup never carries these tables, so an artifact that does was not
# produced by the exporter. Restoring role / role_permission / user_role rows
# would hand out permissions in the target project, so the whole restore is
# refused instead of skipping the table.
SAFE_RESTORE_DENIED_TABLES = frozenset(SAFE_MODE_EXCLUDED_TABLES)

# Tables a safe backup never carries rows for, chats aside (they come when
# the backup includes them, and are merged by chat_restore)
NOT_EXPORTED_TABLES = SAFE_RESTORE_DENIED_TABLES.difference(CHAT_BACKUP_TABLES)

# Rewritten to the restoring user when an artifact from another project is
# applied, so restored entities are not attributed to that project's users
USER_OWNER_COLUMNS = ("author_id", "owner_id")

# Tables where owner_id holds the owning project instead of a user (see
# elitea_core.utils.application_utils: "owner_id": project_id). Pointing it at
# a user there makes every restored row look foreign to its own project.
PROJECT_OWNER_COLUMN = "owner_id"
PROJECT_OWNED_TABLES = frozenset(("applications", "prompts", "skills"))

# Project settings rather than content: a backup that carries rows for these
# replaces the target's rows instead of merging. A merge would keep the target's
# own rows (every project has a seeded 'Default' chat template, colliding on id
# and on the unique name) and drop the backup's under ON CONFLICT DO NOTHING.
REPLACED_ON_RESTORE_TABLES = frozenset(("chat_templates",))

# table -> unique column its rows are matched on instead of the id. A backup tag
# named like one the target already has (under another id) is merged into it, and
# rows referencing the backup's id are repointed; under ON CONFLICT DO NOTHING
# alone the tag is dropped and every association pointing at it fails its FK.
MERGED_BY_KEY_TABLES = {"tags": "name"}

# table -> JSON column holding a list of objects whose 'project_id' key points
# at the project owning the referenced entity (chat_templates.participants)
PROJECT_REFERENCE_JSON_COLUMNS = {"chat_templates": "participants"}

# entity_name of the list entries in those columns that reference a user. User
# ids are global, so an entry restored for a user who is not a member of the
# target project would still resolve and show up there
USER_REFERENCE_ENTITY_NAMES = frozenset(("user",))

# Value used for a column the target requires but the backup does not carry
# (added NOT NULL by a migration that gave it no database default). Types with
# no unambiguous empty value are absent on purpose - inventing one there would
# be a guess, so the restore stops and names the column instead.
FILL_LITERALS = {
    "boolean": "false",
    "smallint": "0",
    "integer": "0",
    "bigint": "0",
    "numeric": "0",
    "decimal": "0",
    "real": "0",
    "double precision": "0",
    "text": "''",
    "character varying": "''",
    "character": "''",
    "json": "'{}'",
    "jsonb": "'{}'",
    "date": "CURRENT_DATE",
    "timestamp without time zone": "CURRENT_TIMESTAMP",
    "timestamp with time zone": "CURRENT_TIMESTAMP",
}


def _quote(identifier):
    return '"{}"'.format(str(identifier).replace('"', '""'))


def _is_literal_insert_tail(tail):
    """ True if everything after 'INSERT INTO <table>' is a quoted column list
        plus VALUES tuples built from literals only - no identifiers, function
        calls or subqueries, so no cross-schema read can be smuggled in """
    match = INSERT_TAIL_RE.match(tail)
    if match is None:
        return False
    #
    values = match.group(1).rstrip()
    # Only the end can hold the suffix: a search over the whole tail retried
    # from every position, which took seconds on a large INSERT
    end = max(len(values) - INSERT_SUFFIX_SCAN, 0)
    values = values[:INSERT_SUFFIX_RE.search(values, end).start()]
    #
    index = 0
    length = len(values)
    depth = 0
    tuples = 0
    #
    while index < length:
        token = VALUE_TOKEN_RE.match(values, index)
        if token is None:
            return False
        #
        if token.group(0) == "(":
            depth += 1
            if depth > 1:
                return False
        elif token.group(0) == ")":
            depth -= 1
            if depth < 0:
                return False
            tuples += 1
        #
        index = token.end()
    #
    return depth == 0 and tuples > 0


def _insert_column_names(tail, tail_match):
    """ Column names of an INSERT tail, in order """
    return [
        name.replace('""', '"')
        for name in re.findall(r'"((?:[^"]|"")*)"', tail[:tail_match.start(1)])
    ]


def insert_column_names(statement):
    """ Column names an INSERT statement writes, in order, or None """
    match = INSERT_RE.match(statement)
    if match is None:
        return None
    #
    tail = statement[match.end():]
    tail_match = INSERT_TAIL_RE.match(tail)
    if tail_match is None:
        return None
    #
    return _insert_column_names(tail, tail_match)


def owner_replacements(table, user_id=None, project_id=None):
    """ The value each owner column of `table` has to be rewritten to """
    replacements = {}
    #
    if user_id is not None:
        for column in USER_OWNER_COLUMNS:
            replacements[column] = user_id
    #
    if table in PROJECT_OWNED_TABLES:
        replacements.pop(PROJECT_OWNER_COLUMN, None)
        if project_id is not None:
            replacements[PROJECT_OWNER_COLUMN] = project_id
    #
    return replacements


def remap_project_references(items, source_project_id, target_project_id):
    """ Point list entries that reference the source project at the target one

    Entries without a project_id (users) or referencing another project (the
    public one) are kept as they are.
    """
    if not isinstance(items, list):
        return items
    #
    result = []
    for item in items:
        if isinstance(item, dict) and item.get("project_id") == source_project_id:
            item = dict(item, project_id=target_project_id)
        result.append(item)
    #
    return result


def remap_entity_ids(items, project_id, id_maps):
    """ Point list entries at the rows their entity was restored as

    Only entries of `project_id` (the project the backup was taken from) are
    restored rows; id_maps is table -> {old id: new id}.
    """
    if not isinstance(items, list) or not id_maps:
        return items
    #
    result = []
    for item in items:
        if isinstance(item, dict) and item.get("project_id") == project_id:
            table = chat_restore.PARTICIPANT_ENTITY_TABLES.get(item.get("entity_name"))
            restored = id_maps.get(table)
            if restored is not None and item.get("id") in restored:
                if restored[item.get("id")] is None:
                    continue
                item = dict(item, id=restored[item.get("id")])
        result.append(item)
    #
    return result


def drop_non_member_users(items, member_user_ids):
    """ Drop list entries that reference a user outside member_user_ids """
    if not isinstance(items, list):
        return items
    #
    members = {int(user_id) for user_id in member_user_ids}
    return [
        item for item in items
        if not (
            isinstance(item, dict)
            and item.get("entity_name") in USER_REFERENCE_ENTITY_NAMES
            and item.get("id") not in members
        )
    ]


def _remap_project_reference_columns(  # pylint: disable=R0913
        cursor, tables, source_project_id, target_project_id, member_user_ids=None,
        id_maps=None, entity_project_id=None,
):
    """ Repoint project references inside JSON columns and drop references to
    users who are not members of the target, return the rows changed

    id_maps (table -> {old id: new id}) repoints the entries of entity_project_id
    at the rows a merge restore gave their entities.
    """
    changed = 0
    #
    for table, column in PROJECT_REFERENCE_JSON_COLUMNS.items():
        if table not in tables:
            continue
        #
        cursor.execute("SELECT id, {}::text FROM {}".format(_quote(column), _quote(table)))
        for row_id, value in cursor.fetchall():
            if value is None:
                continue
            #
            items = json.loads(value)
            remapped = remap_entity_ids(items, entity_project_id, id_maps)
            if source_project_id is not None:
                remapped = remap_project_references(remapped, source_project_id, target_project_id)
            if member_user_ids is not None:
                remapped = drop_non_member_users(remapped, member_user_ids)
            if remapped == items:
                continue
            #
            cursor.execute(
                "UPDATE {} SET {} = %s::jsonb WHERE id = %s".format(_quote(table), _quote(column)),
                (json.dumps(remapped), row_id),
            )
            changed += 1
    #
    return changed


def _value_tuples(body):
    """ Per VALUES tuple, its (start, end) span and the span of each value in it """
    tuples = []
    index = 0
    length = len(body)
    depth = 0
    current = None
    slot_start = 0
    #
    while index < length:
        token = VALUE_TOKEN_RE.match(body, index)
        if token is None:
            return None
        #
        text = token.group(0)
        #
        if text == "(":
            if depth:
                return None
            depth = 1
            current = [token.start(), None, []]
            slot_start = token.end()
        elif depth == 1 and text in (",", ")"):
            current[2].append((slot_start, token.start()))
            if text == ",":
                slot_start = token.end()
            else:
                current[1] = token.end()
                tuples.append(current)
                current = None
                depth = 0
        #
        index = token.end()
    #
    if depth or current is not None:
        return None
    #
    return tuples


def rewrite_insert(statement, replacements=None, missing_columns=(), required_types=None):
    """ Rebuild an INSERT for a schema that drifted from the one backed up

    Owner columns are repointed, columns the target does not have are dropped,
    and columns the target requires get an empty value where the backup has
    none: appended when the column is absent from the statement, substituted
    when it is present but NULL. Both drifts come from migrations - one dropped
    a column the backup still has, another added a NOT NULL one it does not.

    The statement has already passed _is_literal_insert_tail, so every value is
    a literal and every tuple is flat: the slots belonging to a column can be
    found by counting commas, and each tuple is rebuilt from the literals that
    stay. Returns (statement, dropped_values, filled_columns), counting the
    non-NULL values that were dropped and naming the columns that were filled.
    """
    replacements = replacements or {}
    missing = frozenset(missing_columns)
    required = required_types or {}
    #
    match = INSERT_RE.match(statement)
    if match is None:
        return statement, 0, ()
    #
    tail = statement[match.end():]
    tail_match = INSERT_TAIL_RE.match(tail)
    if tail_match is None:
        return statement, 0, ()
    #
    table = match.group(1) or match.group(2)
    names = _insert_column_names(tail, tail_match)
    #
    dropped_slots = {index for index, name in enumerate(names) if name in missing}
    targets = {
        index: str(int(replacements[name]))
        for index, name in enumerate(names)
        if name in replacements and index not in dropped_slots
    }
    #
    # A column the statement does not list can only be filled, so its literal is
    # resolved now; one it does list is only filled where its value is NULL, so
    # an unfillable type stays harmless until such a value actually shows up.
    added = [
        (name, fill_literal(table, name, data_type))
        for name, data_type in required.items()
        if name not in names
    ]
    fillable = {
        index: (name, required[name])
        for index, name in enumerate(names)
        if name in required and index not in dropped_slots and index not in targets
    }
    #
    if not dropped_slots and not targets and not added and not fillable:
        return statement, 0, ()
    #
    kept = [name for index, name in enumerate(names) if index not in dropped_slots]
    if not kept:
        raise ValueError(
            "no column of {} exists in the target schema".format(table)
        )
    #
    values = tail_match.group(1)
    body_end = INSERT_SUFFIX_RE.search(values).start()
    body = values[:body_end]
    #
    tuples = _value_tuples(body)
    if tuples is None:
        return statement, 0, ()
    #
    pieces = []
    cursor = 0
    dropped_values = 0
    filled = [name for name, _ in added]
    #
    for start, end, slots in tuples:
        if len(slots) != len(names):
            return statement, 0, ()
        #
        rebuilt = []
        #
        for index, (slot_start, slot_end) in enumerate(slots):
            text = body[slot_start:slot_end].strip()
            #
            if index in dropped_slots:
                if not NULL_SLOT_RE.match(text):
                    dropped_values += 1
                continue
            #
            if index in fillable and NULL_SLOT_RE.match(text):
                name, data_type = fillable[index]
                text = fill_literal(table, name, data_type)
                if name not in filled:
                    filled.append(name)
            #
            rebuilt.append(targets.get(index, text))
        #
        rebuilt.extend(value for _, value in added)
        #
        pieces.append(body[cursor:start])
        pieces.append("({})".format(", ".join(rebuilt)))
        cursor = end
    #
    pieces.append(body[cursor:])
    #
    return "{} ({}) VALUES{}{}".format(
        statement[:match.end()],
        ", ".join(_quote(name) for name in kept + [name for name, _ in added]),
        "".join(pieces), values[body_end:],
    ), dropped_values, filled


def rewrite_owner_columns(statement, replacements):
    """ Point the owner columns of an INSERT at their new values """
    return rewrite_insert(statement, replacements)[0]


def detect_artifact_kind(head):
    """ Tell a safe (INSERT-only) backup from a raw pg_dump """
    if any(marker in head for marker in PG_DUMP_MARKERS):
        return KIND_PG_DUMP
    if HEADER_MARKER in head:
        return KIND_SAFE
    if "INSERT INTO" in head.upper():
        return KIND_SAFE
    return None


def inspect_head(head, master_key, with_text=False):
    """ What an artifact carries, read from its first bytes only

    head is the start of the uploaded file, possibly cut in the middle of an
    encryption frame or of the archive. with_text also returns the decrypted
    text of the head, (artifact, text). Every frame that is decrypted is still
    verified; a cut after the first one only ends the read.
    """
    from . import backup_crypto  # pylint: disable=C0415
    from . import chat_backup  # pylint: disable=C0415
    #
    encrypted = backup_crypto.is_encrypted(head[:len(backup_crypto.ENVELOPE_MAGIC)])
    if encrypted:
        if master_key is None:
            raise ValueError(
                "this backup is encrypted but no backup encryption key is configured on this setup"
            )
        plain = bytearray()
        try:
            for chunk in backup_crypto.iter_decrypt(iter([head]), master_key):
                plain += chunk
                if len(plain) >= HEADER_SCAN_BYTES:
                    break
        except ValueError:
            if not plain:
                raise
        head = bytes(plain)
    #
    if chat_backup.is_zip(head):
        info = chat_backup.read_zip_info(head)
        if info is None:
            raise ValueError("unrecognized backup file")
        artifact = {
            key: info.get(key) for key in (
                "project_id", "project_name", "chats_count", "attachments_count", "attachments_size",
            )
        }
        artifact["generated_at"] = info.get("created_at")
        artifact["chats_included"] = info.get("chats_included") \
            if info.get("chats_included") in CHAT_OPTIONS else CHATS_NONE
        # A ZIP may carry only skill files: attachment files come with the chats that include them
        artifact["has_attachment_files"] = artifact["chats_included"] == CHATS_WITH_ATTACHMENTS
        artifact["skill_files_count"] = info.get("skill_files_count", 0)
        artifact["kind"] = KIND_SAFE
        text = ""
    else:
        text = head[:HEADER_SCAN_BYTES].decode("utf-8", "replace")
        kind = detect_artifact_kind(text)
        if kind is None:
            raise ValueError("unrecognized backup file")
        artifact = parse_header(text)
        artifact["has_attachment_files"] = False
        artifact["attachments_size"] = 0
        artifact["skill_files_count"] = 0
        artifact["kind"] = kind
    #
    artifact["encrypted"] = encrypted
    return (artifact, text) if with_text else artifact


def parse_header(head):
    """ Read the '-- key: value' block a safe backup starts with """
    result = {}
    #
    for line in head.splitlines():
        line = line.strip()
        if not line.startswith("--"):
            if result:
                break
            continue
        #
        match = HEADER_LINE_RE.match(line)
        if match is None:
            continue
        #
        key, value = match.group(1), match.group(2).strip()
        if key in ("project_id", "project_name", "schema", "mode", "generated_at",
                   "chats_included", "chats_count", "attachments_count"):
            result.setdefault(key, value)
    #
    for key in ("project_id", "chats_count", "attachments_count"):
        if key in result:
            try:
                result[key] = int(result[key])
            except (TypeError, ValueError):
                pass
    #
    if result.get("chats_included") not in CHAT_OPTIONS:
        result["chats_included"] = CHATS_NONE
    #
    return result


class CopyData(str):
    """ A piece of the data lines following a COPY ... FROM stdin statement """


# Yielded once the data of a COPY statement ends
COPY_END = CopyData()


class CopyRows:
    """ File-like reader over the data of the COPY statement just yielded,
        pulling from the same statement stream; copy_expert reads it """

    def __init__(self, stream):
        self._stream = stream
        self._done = False

    def read(self, size=-1):  # pylint: disable=W0613
        if self._done:
            return ""
        for item in self._stream:
            if item is COPY_END:
                break
            if item:
                return str(item)
        self._done = True
        return ""

    def drain(self):
        while self.read():
            pass


def iter_statements(chunks):  # pylint: disable=R0912,R0915
    """ Split a stream of SQL text into executable statements, comments stripped

    A COPY ... FROM stdin statement is followed by its data as CopyData pieces
    and COPY_END; the data is passed on as it is, not parsed.
    """
    code = []
    # Characters of the chunks read since the statement in progress started:
    # summing the parts of code after every chunk was quadratic in its length
    statement_bytes = 0
    state = "normal"
    string_escapes = False
    depth = 0
    tag = ""
    pending = ""
    copy_line_start = False
    #
    for chunk in chunks:
        data = pending + chunk
        pending = ""
        index = 0
        length = len(data)
        #
        while index < length:
            char = data[index]
            #
            if state == "normal":
                two = data[index:index + 2]
                #
                if two == "--":
                    state = "line_comment"
                    index += 2
                    continue
                #
                if two == "/*":
                    state = "block_comment"
                    depth = 1
                    index += 2
                    continue
                #
                if char == "-" and index + 1 >= length:
                    pending = data[index:]
                    index = length
                    continue
                #
                if char == "/" and index + 1 >= length:
                    pending = data[index:]
                    index = length
                    continue
                #
                if char == "$":
                    match = re.match(r"\$[0-9a-zA-Z_]*\$", data[index:])
                    if match is not None:
                        tag = match.group(0)
                        code.append(tag)
                        state = "dollar"
                        index += len(tag)
                        continue
                    if length - index < 64 and "\n" not in data[index:]:
                        pending = data[index:]
                        index = length
                        continue
                #
                if char == "'":
                    previous = "".join(code[-1:])
                    string_escapes = previous.lower().endswith("e")
                    state = "string"
                    code.append(char)
                    index += 1
                    continue
                #
                if char == '"':
                    state = "identifier"
                    code.append(char)
                    index += 1
                    continue
                #
                if char == ";":
                    statement = "".join(code).strip()
                    code = []
                    statement_bytes = -(index + 1)
                    index += 1
                    if statement:
                        yield statement
                        if COPY_START_RE.match(statement):
                            state = "copy_header"
                    continue
                #
                code.append(char)
                index += 1
                continue
            #
            if state == "copy_header":
                # The rest of the COPY line; its data starts on the next one
                newline = data.find("\n", index)
                if newline < 0:
                    index = length
                else:
                    index = newline + 1
                    state = "copy_data"
                    copy_line_start = True
                continue
            #
            if state == "copy_data":
                if copy_line_start:
                    if length - index < 3:
                        pending = data[index:]
                        index = length
                        continue
                    if data.startswith("\\.\n", index):
                        yield COPY_END
                        index += 3
                        statement_bytes = -index
                        state = "normal"
                        continue
                found = data.find("\n\\.\n", index)
                if found < 0:
                    keep = max(index, length - 3)
                    if keep > index:
                        yield CopyData(data[index:keep])
                        copy_line_start = data[keep - 1] == "\n"
                    pending = data[keep:]
                    index = length
                    continue
                yield CopyData(data[index:found + 1])
                yield COPY_END
                index = found + 4
                statement_bytes = -index
                state = "normal"
                continue
            #
            if state == "line_comment":
                newline = data.find("\n", index)
                if newline < 0:
                    index = length
                else:
                    code.append("\n")
                    index = newline + 1
                    state = "normal"
                continue
            #
            if state == "block_comment":
                two = data[index:index + 2]
                if two == "*/":
                    depth -= 1
                    index += 2
                    if depth <= 0:
                        state = "normal"
                        code.append(" ")
                    continue
                if two == "/*":
                    depth += 1
                    index += 2
                    continue
                if index + 1 >= length:
                    pending = data[index:]
                    index = length
                    continue
                index += 1
                continue
            #
            if state == "string":
                if string_escapes and char == "\\":
                    if index + 1 >= length:
                        pending = data[index:]
                        index = length
                        continue
                    code.append(data[index:index + 2])
                    index += 2
                    continue
                #
                if char == "'":
                    if index + 1 >= length:
                        pending = data[index:]
                        index = length
                        continue
                    if data[index + 1] == "'":
                        code.append("''")
                        index += 2
                        continue
                    code.append(char)
                    state = "normal"
                    index += 1
                    continue
                #
                code.append(char)
                index += 1
                continue
            #
            if state == "identifier":
                if char == '"':
                    if index + 1 >= length:
                        pending = data[index:]
                        index = length
                        continue
                    if data[index + 1] == '"':
                        code.append('""')
                        index += 2
                        continue
                    code.append(char)
                    state = "normal"
                    index += 1
                    continue
                #
                code.append(char)
                index += 1
                continue
            #
            if state == "dollar":
                closing = data.find(tag, index)
                if closing < 0:
                    keep = max(index, length - len(tag))
                    code.append(data[index:keep])
                    pending = data[keep:]
                    index = length
                    continue
                code.append(data[index:closing + len(tag)])
                index = closing + len(tag)
                state = "normal"
                continue
        #
        if state in ("copy_header", "copy_data"):
            statement_bytes = 0
            continue
        statement_bytes += length - len(pending)
        if statement_bytes > MAX_STATEMENT_BYTES:
            raise ValueError("Statement exceeds the size limit")
    #
    if state in ("copy_header", "copy_data"):
        if pending.rstrip("\r\n") == "\\.":
            yield COPY_END
            return
        raise ValueError("COPY data is not terminated")
    #
    statement = "".join(code).strip()
    if statement:
        yield statement


def copy_column_names(statement):
    """ Column names a COPY statement of a safe backup loads, in order """
    columns = statement[statement.index("("):statement.rindex(")")]
    return [name.replace('""', '"') for name in re.findall(r'"((?:[^"]|"")*)"', columns)]


def classify_statement(statement):
    """ Return (kind, table) for a statement of a safe backup """
    if TRANSACTION_RE.match(statement):
        return STATEMENT_TRANSACTION, None
    #
    match = INSERT_RE.match(statement)
    if match is not None:
        if not _is_literal_insert_tail(statement[match.end():]):
            return STATEMENT_UNSUPPORTED, None
        return STATEMENT_INSERT, match.group(1) or match.group(2)
    #
    match = COPY_RE.match(statement)
    if match is not None:
        return STATEMENT_COPY, match.group(1).replace('""', '"')
    #
    match = SETVAL_RE.match(statement)
    if match is not None:
        table, column, max_column, from_table = match.groups()
        if table == from_table and column == max_column:
            return STATEMENT_SETVAL, table
        return STATEMENT_UNSUPPORTED, None
    #
    if SET_RE.match(statement):
        return STATEMENT_SET, None
    #
    return STATEMENT_UNSUPPORTED, None


def _dbapi_connection(raw_connection):
    """ Unwrap a SQLAlchemy pool connection down to the psycopg2 one """
    for attribute in ("driver_connection", "dbapi_connection", "connection"):
        candidate = getattr(raw_connection, attribute, None)
        if candidate is not None and hasattr(candidate, "cursor"):
            return candidate
    return raw_connection


# pg_catalog rather than information_schema: its views are slow on a database
# holding many project schemas
SCHEMA_TABLES_SQL = (
    "select c.relname from pg_class c"
    " join pg_namespace n on n.oid = c.relnamespace"
    " where n.nspname = %s and c.relkind in ('r', 'p')"
)

SCHEMA_COLUMNS_SQL = (
    "select c.relname, a.attname from pg_attribute a"
    " join pg_class c on c.oid = a.attrelid"
    " join pg_namespace n on n.oid = c.relnamespace"
    " where n.nspname = %s and c.relkind in ('r', 'p', 'v', 'm', 'f')"
    " and a.attnum > 0 and not a.attisdropped"
)

REQUIRED_COLUMNS_SQL = (
    "select c.relname, a.attname, " + DATA_TYPE_SQL +
    " from pg_attribute a"
    " join pg_class c on c.oid = a.attrelid"
    " join pg_namespace n on n.oid = c.relnamespace" + DATA_TYPE_JOINS +
    " left join pg_attrdef d on d.adrelid = a.attrelid and d.adnum = a.attnum"
    " where n.nspname = %s and c.relkind in ('r', 'p', 'f')"
    " and a.attnum > 0 and not a.attisdropped and a.attnotnull"
    " and d.oid is null and a.attidentity = '' and a.attgenerated = ''"
)


COLUMN_TYPES_SQL = (
    "select c.relname, a.attname, format_type(a.atttypid, a.atttypmod)"
    " from pg_attribute a"
    " join pg_class c on c.oid = a.attrelid"
    " join pg_namespace n on n.oid = c.relnamespace"
    " where n.nspname = %s and c.relkind in ('r', 'p', 'f')"
    " and a.attnum > 0 and not a.attisdropped"
)


def list_schema_tables(cursor, schema):
    """ Base tables present in a schema """
    cursor.execute(SCHEMA_TABLES_SQL, (schema,))
    return {row[0] for row in cursor.fetchall()}


def schema_columns(cursor, schema):
    """ table -> set of its column names """
    cursor.execute(SCHEMA_COLUMNS_SQL, (schema,))
    #
    columns = {}
    for table, column in cursor.fetchall():
        columns.setdefault(table, set()).add(column)
    return columns


def column_types(cursor, schema):
    """ table -> {column: its type as SQL} """
    cursor.execute(COLUMN_TYPES_SQL, (schema,))
    #
    columns = {}
    for table, column, data_type in cursor.fetchall():
        columns.setdefault(table, {})[column] = data_type
    return columns


def required_columns(cursor, schema):
    """ table -> {column: data type} for columns a row can not omit

    NOT NULL, no database default and not generated: a backup taken before the
    migration that added such a column carries no value for it, and leaving it
    out fails the INSERT.
    """
    cursor.execute(REQUIRED_COLUMNS_SQL, (schema,))
    #
    columns = {}
    for table, column, data_type in cursor.fetchall():
        columns.setdefault(table, {})[column] = data_type
    return columns


def fill_literal(table, column, data_type):
    """ The empty value to give a required column the backup has no value for """
    literal = FILL_LITERALS.get(str(data_type).lower())
    #
    if literal is None:
        raise ValueError(
            "the target schema requires {}.{} ({}), this backup carries no value for "
            "it and there is no obvious empty one; give the column a database default "
            "and restore again".format(table, column, data_type)
        )
    #
    return literal


def server_settings(cursor):
    """ Configuration parameters the target server knows, lowercased """
    cursor.execute("select name from pg_settings")
    return {str(row[0]).lower() for row in cursor.fetchall()}


def foreign_key_parents(cursor, schema):
    """ table -> set of tables it references """
    cursor.execute(
        "select child.relname, parent.relname"
        " from pg_constraint con"
        " join pg_class child on child.oid = con.conrelid"
        " join pg_class parent on parent.oid = con.confrelid"
        " join pg_namespace child_ns on child_ns.oid = child.relnamespace"
        " join pg_namespace parent_ns on parent_ns.oid = parent.relnamespace"
        " where con.contype = 'f'"
        " and child_ns.nspname = %s and parent_ns.nspname = %s",
        (schema, schema),
    )
    #
    parents = {}
    for child, parent in cursor.fetchall():
        if child != parent:
            parents.setdefault(child, set()).add(parent)
    return parents


def referencing_columns(cursor, schema, table):
    """ child table -> its column of a single-column foreign key onto `table` """
    cursor.execute(
        "select child.relname, att.attname"
        " from pg_constraint con"
        " join pg_class child on child.oid = con.conrelid"
        " join pg_class parent on parent.oid = con.confrelid"
        " join pg_namespace child_ns on child_ns.oid = child.relnamespace"
        " join pg_namespace parent_ns on parent_ns.oid = parent.relnamespace"
        " join pg_attribute att on att.attrelid = con.conrelid and att.attnum = con.conkey[1]"
        " where con.contype = 'f' and array_length(con.conkey, 1) = 1"
        " and child_ns.nspname = %s and parent_ns.nspname = %s and parent.relname = %s",
        (schema, schema, table),
    )
    return {child: column for child, column in cursor.fetchall() if child != table}


def foreign_key_references(cursor, schema, table):
    """ [(column, parent, parent column)] of the single-column foreign keys of `table` """
    cursor.execute(
        "select att.attname, parent.relname, parent_att.attname"
        " from pg_constraint con"
        " join pg_class child on child.oid = con.conrelid"
        " join pg_class parent on parent.oid = con.confrelid"
        " join pg_namespace child_ns on child_ns.oid = child.relnamespace"
        " join pg_namespace parent_ns on parent_ns.oid = parent.relnamespace"
        " join pg_attribute att on att.attrelid = con.conrelid and att.attnum = con.conkey[1]"
        " join pg_attribute parent_att"
        " on parent_att.attrelid = con.confrelid and parent_att.attnum = con.confkey[1]"
        " where con.contype = 'f' and array_length(con.conkey, 1) = 1"
        " and child_ns.nspname = %s and parent_ns.nspname = %s and child.relname = %s",
        (schema, schema, table),
    )
    return [tuple(row) for row in cursor.fetchall() if row[1] != table]


def _drop_orphans(cursor, child, source, references, skip_column):
    """ Drop the staged rows pointing at a parent row the target does not have, return count

    A version the backup skipped (ON CONFLICT DO NOTHING) or never carried
    leaves its association rows behind, failing the whole restore otherwise.
    """
    dropped = 0
    for column, parent, parent_column in references:
        if column == skip_column:
            continue
        cursor.execute(
            "DELETE FROM {source} s WHERE s.{column} IS NOT NULL AND NOT EXISTS"
            " (SELECT 1 FROM {parent} p WHERE p.{parent_column} = s.{column})".format(
                source=source, column=_quote(column),
                parent=_quote(parent), parent_column=_quote(parent_column),
            )
        )
        dropped += max(cursor.rowcount, 0)
    #
    if dropped:
        log.warning(
            "project_restore: %s rows of %s reference rows the target does not have;"
            " skipping them", dropped, child,
        )
    return dropped


def _staging_name(table, suffix=""):
    return "pg_temp.{}".format(_quote("restore_{}{}".format(table, suffix)))


def _ensure_staged(cursor, table, staged):
    """ The temp table collecting the rows of `table` """
    if table not in staged:
        staged[table] = _staging_name(table)
        cursor.execute(
            "CREATE TEMP TABLE {} (LIKE {} INCLUDING DEFAULTS) ON COMMIT DROP".format(
                staged[table], _quote(table),
            )
        )
    return staged[table]


def _stage_insert(cursor, statement, table, staged):
    """ Point an INSERT at the temp table collecting the rows of `table` """
    _ensure_staged(cursor, table, staged)
    #
    match = INSERT_RE.match(statement)
    return "INSERT INTO {}{}".format(staged[table], statement[match.end():])


def load_copy(  # pylint: disable=R0913,R0914
        cursor, table, names, rows, destination, types,
        missing=(), replacements=None, required=None, references=(),
):
    """ Load the data of a COPY block into `destination`, return
        (rows inserted, dropped non-NULL values, filled columns)

    The rows go to a temp table of text columns named like the backup's, then
    into the destination with one INSERT ... SELECT. Postgres parses the data,
    so no value is ever read as SQL, and the schema drift rewrite_insert
    handles for an INSERT is a select list here: columns the target lacks are
    left out, owner columns repointed, required columns filled where NULL.
    references, the (column, parent, parent column) foreign keys of the table,
    drop the rows pointing at a parent row the target does not have - one the
    backup did not carry, or skipped as already present - instead of failing
    the restore on it. Returns the dropped rows too.
    """
    replacements = replacements or {}
    required = required or {}
    dropped = frozenset(missing)
    missing = [name for name in names if name in dropped]
    kept = [name for name in names if name not in dropped]
    #
    added = [
        (name, fill_literal(table, name, data_type))
        for name, data_type in required.items()
        if name not in names
    ]
    if not kept and not added:
        raise ValueError("no column of {} exists in the target schema".format(table))
    #
    loader = _staging_name(table, "__load")
    cursor.execute("DROP TABLE IF EXISTS {}".format(loader))
    cursor.execute("CREATE TEMP TABLE {} ({}) ON COMMIT DROP".format(
        loader, ", ".join("{} text".format(_quote(name)) for name in names),
    ))
    cursor.copy_expert(
        "COPY {} ({}) FROM STDIN".format(loader, ", ".join(_quote(name) for name in names)), rows,
    )
    #
    nullable = [name for name in kept if name in required and name not in replacements]
    checks = ["count({})".format(_quote(name)) for name in missing] + [
        "count(*) filter (where {} is null)".format(_quote(name)) for name in nullable
    ]
    counts = ()
    if checks:
        cursor.execute("SELECT {} FROM {}".format(", ".join(checks), loader))
        counts = cursor.fetchone()
    dropped_values = sum(counts[:len(missing)])
    # Only a column that actually holds a NULL needs a value, as for an INSERT
    fills = {
        name: fill_literal(table, name, required[name])
        for name, count in zip(nullable, counts[len(missing):]) if count
    }
    filled = [name for name, _ in added] + list(fills)
    #
    expressions = []
    for name in kept:
        if name in replacements:
            expressions.append(str(int(replacements[name])))
        elif name in fills:
            expressions.append("COALESCE(s.{}::{}, {})".format(_quote(name), types[name], fills[name]))
        else:
            expressions.append("s.{}::{}".format(_quote(name), types[name]))
    expressions.extend(literal for _, literal in added)
    #
    orphans = 0
    for column, parent, parent_column in references:
        if column not in kept or column in replacements:
            continue
        cursor.execute(
            "DELETE FROM {} s WHERE s.{column} IS NOT NULL AND NOT EXISTS"
            " (SELECT 1 FROM {} p WHERE p.{} = s.{column}::{})".format(
                loader, _quote(parent), _quote(parent_column), types[column], column=_quote(column),
            )
        )
        orphans += max(cursor.rowcount, 0)
    if orphans:
        log.warning(
            "project_restore: %s rows of %s reference rows the target does not have;"
            " skipping them", orphans, table,
        )
    #
    cursor.execute(
        "INSERT INTO {} ({}) SELECT {} FROM {} s ON CONFLICT DO NOTHING".format(
            destination, ", ".join(_quote(name) for name in kept + [name for name, _ in added]),
            ", ".join(expressions), loader,
        )
    )
    inserted = max(cursor.rowcount, 0)
    cursor.execute("DROP TABLE {}".format(loader))
    #
    return inserted, dropped_values, filled, orphans


def _merge_by_key(cursor, table, key, source, columns):
    """ Move staged rows into `table` matching on `key`, return (map, merged, inserted)

    A row whose key the target already has is not inserted, its id is mapped to
    the target's row. The others keep their id when it is free and get one past
    the highest in use when it is not.
    """
    mapping = _staging_name(table, "_map")
    others = [name for name in columns if name != "id"]
    quoted = {
        "map": mapping, "source": source, "table": _quote(table), "key": _quote(key),
        "columns": ", ".join(_quote(name) for name in columns),
        "source_columns": ", ".join("s.{}".format(_quote(name)) for name in columns),
        "others": ", ".join(_quote(name) for name in others),
    }
    #
    cursor.execute(
        "CREATE TEMP TABLE {map} (old_id bigint PRIMARY KEY, new_id bigint NOT NULL)"
        " ON COMMIT DROP".format(**quoted)
    )
    cursor.execute(
        "INSERT INTO {map} SELECT DISTINCT ON (s.id) s.id, t.id FROM {source} s"
        " JOIN {table} t ON t.{key} = s.{key} ORDER BY s.id".format(**quoted)
    )
    merged = max(cursor.rowcount, 0)
    #
    cursor.execute(
        "INSERT INTO {table} ({columns}) SELECT DISTINCT ON (s.id) {source_columns}"
        " FROM {source} s WHERE NOT EXISTS (SELECT 1 FROM {map} m WHERE m.old_id = s.id)"
        " AND NOT EXISTS (SELECT 1 FROM {table} t WHERE t.id = s.id)"
        " ORDER BY s.id".format(**quoted)
    )
    inserted = max(cursor.rowcount, 0)
    #
    cursor.execute(
        "WITH pending AS ("
        " SELECT DISTINCT ON (s.id) s.* FROM {source} s"
        " WHERE NOT EXISTS (SELECT 1 FROM {map} m WHERE m.old_id = s.id)"
        " AND NOT EXISTS (SELECT 1 FROM {table} t WHERE t.{key} = s.{key})"
        " ORDER BY s.id"
        "), numbered AS ("
        " SELECT p.*, (SELECT COALESCE(MAX(id), 0) FROM {table})"
        " + row_number() OVER (ORDER BY p.id) AS restore_new_id FROM pending p"
        "), moved AS ("
        " INSERT INTO {table} (id, {others}) SELECT restore_new_id, {others} FROM numbered"
        " RETURNING id, {key}"
        ") INSERT INTO {map} SELECT n.id, i.id FROM numbered n"
        " JOIN moved i ON i.{key} = n.{key}".format(**quoted)
    )
    inserted += max(cursor.rowcount, 0)
    #
    return mapping, merged, inserted


def _flush_staged(  # pylint: disable=R0913
        cursor, staged, children, columns_by_table, summary, child_references=None,
):
    """ Apply the staged rows: merged tables first, then the rows referencing them """
    mappings = {}
    #
    for table, key in MERGED_BY_KEY_TABLES.items():
        if table not in staged:
            continue
        #
        mapping, merged, inserted = _merge_by_key(
            cursor, table, key, staged[table], sorted(columns_by_table[table]),
        )
        mappings[table] = mapping
        if merged:
            summary["merged_rows"][table] = merged
        if inserted:
            summary["rows"][table] = summary["rows"].get(table, 0) + inserted
            summary["total_rows"] += inserted
    #
    for child, (parent, column) in children.items():
        if child not in staged:
            continue
        #
        orphans = _drop_orphans(
            cursor, child, staged[child], (child_references or {}).get(child, ()), column,
        )
        if orphans:
            summary["orphan_rows"][child] = orphans
        #
        columns = sorted(columns_by_table[child])
        select_list = ", ".join(
            "COALESCE(m.new_id, s.{0})".format(_quote(name))
            if name == column and parent in mappings else "s.{}".format(_quote(name))
            for name in columns
        )
        join = " LEFT JOIN {} m ON m.old_id = s.{}".format(
            mappings[parent], _quote(column),
        ) if parent in mappings else ""
        #
        cursor.execute(
            "INSERT INTO {} ({}) SELECT {} FROM {} s{} ON CONFLICT DO NOTHING".format(
                _quote(child), ", ".join(_quote(name) for name in columns),
                select_list, staged[child], join,
            )
        )
        if cursor.rowcount and cursor.rowcount > 0:
            summary["rows"][child] = summary["rows"].get(child, 0) + cursor.rowcount
            summary["total_rows"] += cursor.rowcount


def _load_id_maps(cursor, maps):
    """ table -> {old id: new id} of the restored entities chats and templates point at """
    loaded = {}
    tables = set(chat_restore.PARTICIPANT_ENTITY_TABLES.values()).union(chat_restore.PARTICIPANT_VERSION_TABLES.values())
    for table in sorted(tables.intersection(maps)):
        # new_id NULL: the entity was not restored and has no row in the target
        cursor.execute("SELECT old_id, new_id FROM {}".format(maps[table]))
        loaded[table] = dict(cursor.fetchall())
    return loaded


def _backup_project_id(source_project_id, chat_context, owner_project_id, project_id):
    """ The project the backup was taken from: its entries are the restored rows """
    for value in (source_project_id, (chat_context or {}).get("source_project_id"), owner_project_id, project_id):
        if value is not None:
            return value
    return None


def _merge_entities(cursor, schema, staged, columns_by_table, types_by_table, summary,  # pylint: disable=R0913
                    cross_project=False):
    """ Copy the staged entity rows in with fresh ids, return their maps loaded """
    entity_tables = {table: name for table, name in staged.items() if table not in CHAT_BACKUP_TABLES}
    if not entity_tables:
        return {}
    #
    result, maps = entity_restore.merge_entities(
        cursor, entity_tables, columns_by_table, types_by_table,
        entity_restore.foreign_keys(cursor, schema), entity_restore.serial_tables(cursor, schema),
        cross_project,
    )
    summary["entities"] = result
    for table, stats in result.items():
        if stats.get("restored"):
            summary["rows"][table] = summary["rows"].get(table, 0) + stats["restored"]
            summary["total_rows"] += stats["restored"]
        if stats.get("merged"):
            summary["merged_rows"][table] = stats["merged"]
        if stats.get("orphans"):
            summary["orphan_rows"][table] = summary["orphan_rows"].get(table, 0) + stats["orphans"]
    return _load_id_maps(cursor, maps)


def expand_with_parents(tables, parents):
    """ Add the FK ancestors of the requested tables """
    result = set(tables)
    queue = list(tables)
    #
    while queue:
        for parent in parents.get(queue.pop(), ()):
            if parent not in result:
                result.add(parent)
                queue.append(parent)
    #
    return result


def scan_backup_tables(open_chunks):
    """ Tables an artifact carries statements for """
    tables = set()
    #
    for statement in iter_statements(open_chunks()):
        if isinstance(statement, CopyData):
            continue
        _, table = classify_statement(statement)
        if table:
            tables.add(table)
    #
    return tables


def _record_dropped(summary, schema, table, columns, values=0):
    """ Note the columns a table lost to schema drift, warning once per table """
    if table not in summary["dropped_columns"]:
        log.warning(
            "project_restore: %s.%s does not exist in %s, dropping it from the restore",
            table, ", ".join(columns), schema,
        )
    #
    recorded = summary["dropped_columns"].setdefault(table, [])
    for column in columns:
        if column not in recorded:
            recorded.append(column)
    #
    summary["dropped_values"] += values


def _record_filled(summary, schema, table, columns):
    """ Note the required columns the backup had no value for """
    if table not in summary["filled_columns"]:
        log.warning(
            "project_restore: %s requires %s.%s, which this backup has no value for;"
            " restoring it empty", schema, table, ", ".join(columns),
        )
    #
    recorded = summary["filled_columns"].setdefault(table, [])
    for column in columns:
        if column not in recorded:
            recorded.append(column)


class _StepTimer:
    """ Seconds each restore step took, logged once the restore ends """

    def __init__(self):
        self.started = self.last = time.monotonic()
        self.steps = {}

    def mark(self, step):
        now = time.monotonic()
        self.steps[step] = round(self.steps.get(step, 0) + now - self.last, 3)
        self.last = now

    def log(self, schema, outcome):
        log.info(
            "project_restore_timing: %s %s in %.3fs %s",
            schema, outcome, time.monotonic() - self.started, self.steps,
        )


def restore_safe_backup(  # pylint: disable=R0912,R0913,R0914,R0915
        raw_connection, open_chunks, schema,
        tables=None, include_parents=False, truncate=False, dry_run=False,
        denied_tables=(), owner_user_id=None, owner_project_id=None,
        source_project_id=None, member_user_ids=None,
        backup_chats=CHATS_NONE, restore_chats=CHATS_NONE, chat_context=None,
        attachment_handler=None, skill_file_handler=None, project_id=None,
        lock_timeout=None,
):
    """ Apply a safe (INSERT-only) backup to a schema, return a summary

    member_user_ids, when given, are the users of the target project: user
    references restored into JSON columns are kept only for them.

    backup_chats is what the artifact declares it carries, restore_chats what
    the user asked for. Chats of a backup that carries them are skipped when
    not requested; otherwise the chat tables stay denied like before.
    attachment_handler(cursor, attachments, dry_run) uploads or re-links the
    files of the restored attachment messages and returns a summary; its
    prepare(dry_run), when present, uploads the files before any lock is taken.
    skill_file_handler(cursor, dry_run) uploads the skill file objects the
    restored rows reference before they commit and returns a summary.
    project_id is the target project: while the restore runs, elitea_core
    deletes none of its skill file objects.

    lock_timeout bounds how long the restore waits for the project tables.
    """
    timer = _StepTimer()
    dbapi_connection = _dbapi_connection(raw_connection)
    requested = {table.strip() for table in (tables or ()) if table.strip()}
    denied = frozenset(denied_tables)
    #
    chat_tables_skipped = frozenset()
    with_chats = backup_chats != CHATS_NONE and restore_chats != CHATS_NONE
    if backup_chats != CHATS_NONE:
        denied = denied.difference(CHAT_BACKUP_TABLES)
        if not with_chats:
            chat_tables_skipped = CHAT_BACKUP_TABLES
    #
    blocked = sorted(requested.intersection(denied))
    if blocked:
        raise ValueError(
            "Tables not allowed in a safe restore: {}".format(", ".join(blocked))
        )
    #
    with dbapi_connection.cursor() as cursor:
        existing = list_schema_tables(cursor, schema)
        if not existing:
            raise ValueError("Schema {} has no tables".format(schema))
        #
        columns_by_table = schema_columns(cursor, schema)
        required_by_table = required_columns(cursor, schema)
        types_by_table = column_types(cursor, schema)
        #
        children = {}
        for parent in MERGED_BY_KEY_TABLES:
            if parent in existing:
                for child, column in referencing_columns(cursor, schema, parent).items():
                    children[child] = (parent, column)
        child_references = {
            child: foreign_key_references(cursor, schema, child) for child in children
        }
        #
        parents = foreign_key_parents(cursor, schema)
        #
        if requested and include_parents:
            requested = expand_with_parents(requested, parents)
            requested = requested.difference(denied)
    # The catalog reads opened a transaction; the one writing starts later
    dbapi_connection.rollback()
    timer.mark("catalog")
    #
    unknown = sorted(requested.difference(existing))
    if unknown:
        raise ValueError("Tables not present in {}: {}".format(schema, ", ".join(unknown)))
    #
    summary = {
        "target_schema": schema,
        "partial": bool(requested),
        "requested_tables": sorted(requested),
        "dry_run": bool(dry_run),
        "truncated_tables": [],
        "truncate_cascade": False,
        "replaced_tables": [],
        "remapped_rows": 0,
        "merged_rows": {},
        "applied_tables": [],
        "rows": {},
        "total_rows": 0,
        "statements": 0,
        "skipped_tables": [],
        "dropped_columns": {},
        "dropped_values": 0,
        "filled_columns": {},
        "orphan_rows": {},
    }
    #
    truncate_targets = []
    if truncate:
        if requested:
            truncate_targets = sorted(requested.difference(chat_tables_skipped))
        else:
            carried = scan_backup_tables(open_chunks)
            # The rows of an orphaned table are skipped: its target rows stay too
            missing_parents = NOT_EXPORTED_TABLES.difference(carried)
            truncate_targets = sorted(
                table for table in carried.intersection(existing).difference(denied)
                .difference(chat_tables_skipped)
                if not parents.get(table, set()).intersection(missing_parents)
            )
        # Replacing chats empties every chat table, not only those the backup has rows for
        if with_chats:
            truncate_targets = sorted(
                set(truncate_targets).union(CHAT_BACKUP_TABLES.intersection(existing))
            )
    #
    seen_tables = set()
    skipped_tables = set()
    orphaned_tables = set()
    replaced_tables = set()
    #
    # Rows of merged tables and of the tables referencing them are collected in
    # temp tables and applied once the whole artifact has been read
    staged_candidates = set(MERGED_BY_KEY_TABLES).intersection(existing).union(children)
    # A merge gives every restored row a fresh id (entity_restore): the backup's
    # ids belong to another project, or to rows the target deleted since
    merge = not truncate
    if merge:
        staged_candidates = existing.difference(CHAT_BACKUP_TABLES).difference(REPLACED_ON_RESTORE_TABLES)
    if with_chats:
        staged_candidates.update(CHAT_BACKUP_TABLES.intersection(existing))
    staged = {}
    deferred_setvals = []
    #
    # Files go to storage before the transaction, not while the tables are locked
    if truncate_targets:
        timer.mark("scan")
    if with_chats and hasattr(attachment_handler, "prepare"):
        # A replace truncates the chats first: none of them is skipped then
        skip = () if "chat_conversations" in truncate_targets \
            else existing_conversations(dbapi_connection, schema, existing)
        attachment_handler.prepare(dry_run, skip)
        timer.mark("attachment_upload")
    #
    cursor = dbapi_connection.cursor()
    #
    try:
        if lock_timeout:
            cursor.execute("SELECT set_config('lock_timeout', %s, true)", (lock_timeout,))
        cursor.execute("SET LOCAL search_path TO {}, public".format(_quote(schema)))
        # Before any TRUNCATE: truncating first deadlocks with a core delete holding the lock
        if project_id is not None:
            cursor.execute(SKILL_FILE_WRITE_LOCK, (project_id,))
        #
        if truncate_targets:
            cursor.execute(
                "TRUNCATE {} RESTART IDENTITY CASCADE".format(
                    ", ".join(_quote(table) for table in truncate_targets)
                )
            )
            summary["truncated_tables"] = truncate_targets
            summary["truncate_cascade"] = True
        #
        statements = iter_statements(open_chunks())
        for statement in statements:
            if isinstance(statement, CopyData):
                raise ValueError("COPY data outside a COPY statement in backup file")
            #
            kind, table = classify_statement(statement)
            rows = CopyRows(statements) if kind == STATEMENT_COPY else None
            #
            if kind in (STATEMENT_TRANSACTION, STATEMENT_SET):
                continue
            #
            if kind == STATEMENT_UNSUPPORTED:
                raise ValueError(
                    "Unsupported statement in backup file: {}".format(
                        " ".join(statement.split())[:160]
                    )
                )
            #
            if table in denied:
                raise ValueError(
                    "table not allowed in safe restore: {}".format(table)
                )
            #
            if table is None or table not in existing or table in chat_tables_skipped \
                    or (requested and table not in requested):
                skipped_tables.add(table or "?")
                if rows is not None:
                    rows.drain()
                continue
            #
            # A safe backup does not carry the tables the exporter leaves out
            # (eval_run), so rows referencing them would fail their FK; older
            # backups still carry such children (eval_case_execution)
            if table not in seen_tables and parents.get(table, set()).intersection(
                    NOT_EXPORTED_TABLES.difference(seen_tables).union(orphaned_tables)):
                orphaned_tables.add(table)
                skipped_tables.add(table)
                if rows is not None:
                    rows.drain()
                continue
            #
            # A backup taken before a migration carries columns the target no
            # longer has; they are dropped instead of failing the whole restore
            known_columns = columns_by_table.get(table, set())
            #
            if kind == STATEMENT_INSERT:
                names = insert_column_names(statement) or ()
                missing = [name for name in names if name not in known_columns]
                # Chat authors are re-mapped by membership in chat_restore instead
                replacements = {} if table in CHAT_BACKUP_TABLES else \
                    owner_replacements(table, owner_user_id, owner_project_id)
                # The other direction of the same drift: a column the target
                # requires but this backup has no value for gets an empty one
                required = required_by_table.get(table, {})
                if required and not NULL_VALUE_RE.search(statement):
                    # No NULL anywhere, so only an omitted column lacks a value
                    required = {
                        name: data_type for name, data_type in required.items()
                        if name not in names
                    }
                #
                if missing or replacements or required:
                    statement, dropped_values, filled = rewrite_insert(
                        statement, replacements, missing, required,
                    )
                    if missing:
                        _record_dropped(summary, schema, table, missing, dropped_values)
                    if filled:
                        _record_filled(summary, schema, table, filled)
                #
                # Emptied right before the first row of the backup lands, so a
                # backup without rows for the table leaves the target's alone
                if table in REPLACED_ON_RESTORE_TABLES and table not in replaced_tables \
                        and table not in truncate_targets:
                    cursor.execute("DELETE FROM {}".format(_quote(table)))
                    replaced_tables.add(table)
            #
            if kind == STATEMENT_COPY:
                names = copy_column_names(statement)
                if table in REPLACED_ON_RESTORE_TABLES and table not in replaced_tables \
                        and table not in truncate_targets:
                    cursor.execute("DELETE FROM {}".format(_quote(table)))
                    replaced_tables.add(table)
                seen_tables.add(table)
                destination = _ensure_staged(cursor, table, staged) \
                    if table in staged_candidates else _quote(table)
                missing = [name for name in names if name not in known_columns]
                try:
                    inserted, dropped_values, filled, orphans = load_copy(
                        cursor, table, names, rows, destination, types_by_table.get(table, {}),
                        missing=missing,
                        replacements={} if table in CHAT_BACKUP_TABLES else
                        owner_replacements(table, owner_user_id, owner_project_id),
                        required=required_by_table.get(table, {}),
                        # Staged rows are checked once their parents are merged
                        references=() if table in staged_candidates
                        else foreign_key_references(cursor, schema, table),
                    )
                except psycopg2.Error as exc:
                    raise ValueError(
                        "copy failed on {}: {}".format(
                            table, str(getattr(exc, "pgerror", None) or exc).strip(),
                        )
                    ) from exc
                if orphans:
                    summary["orphan_rows"][table] = summary["orphan_rows"].get(table, 0) + orphans
                if missing:
                    _record_dropped(summary, schema, table, missing, dropped_values)
                if filled:
                    _record_filled(summary, schema, table, filled)
                summary["statements"] += 1
                if table not in staged and inserted:
                    summary["rows"][table] = summary["rows"].get(table, 0) + inserted
                    summary["total_rows"] += inserted
                continue
            #
            if kind == STATEMENT_SETVAL:
                # pg_get_serial_sequence() errors out on an unknown column
                column = SETVAL_RE.match(statement).group(2)
                if column not in known_columns:
                    _record_dropped(summary, schema, table, [column])
                    continue
            #
            seen_tables.add(table)
            #
            if table in staged_candidates:
                if kind == STATEMENT_SETVAL:
                    deferred_setvals.append((table, statement))
                    continue
                statement = _stage_insert(cursor, statement, table, staged)
            #
            try:
                cursor.execute(statement)
            except psycopg2.Error as exc:
                raise ValueError(
                    "{} failed on {}: {}".format(
                        kind, table, str(getattr(exc, "pgerror", None) or exc).strip(),
                    )
                ) from exc
            #
            summary["statements"] += 1
            #
            if table in staged:
                continue
            #
            if kind == STATEMENT_INSERT and cursor.rowcount and cursor.rowcount > 0:
                summary["rows"][table] = summary["rows"].get(table, 0) + cursor.rowcount
                summary["total_rows"] += cursor.rowcount
        timer.mark("statements")
        #
        id_maps = {}
        try:
            if merge:
                id_maps = _merge_entities(
                    cursor, schema, staged, columns_by_table, types_by_table, summary,
                    cross_project=source_project_id is not None and source_project_id != owner_project_id,
                )
            else:
                _flush_staged(
                    cursor, staged, children, columns_by_table, summary, child_references,
                )
            timer.mark("merge")
            if with_chats:
                context = dict(chat_context or {}, member_user_ids=member_user_ids, entity_maps=id_maps)
                summary["chats"], attachments = chat_restore.merge_chats(
                    cursor, staged, columns_by_table, existing, context,
                )
                summary["chats"]["included"] = restore_chats
                timer.mark("chat_merge")
                if attachment_handler is not None:
                    summary["attachments"] = attachment_handler(cursor, attachments, dry_run)
                    timer.mark("attachment_link")
            if skill_file_handler is not None and SKILL_FILES_TABLE in seen_tables:
                summary["skill_files"] = skill_file_handler(cursor, dry_run)
            for table, statement in deferred_setvals:
                cursor.execute(statement)
                summary["statements"] += 1
        except psycopg2.Error as exc:
            raise ValueError(
                "insert failed on {}: {}".format(
                    ", ".join(sorted(staged)) or "?",
                    str(getattr(exc, "pgerror", None) or exc).strip(),
                )
            ) from exc
        #
        # Rows restored from another project still reference it inside JSON,
        # and may reference users who are not members of this one
        cross_project = source_project_id is not None and owner_project_id is not None \
            and source_project_id != owner_project_id
        if cross_project or member_user_ids is not None or id_maps:
            summary["remapped_rows"] = _remap_project_reference_columns(
                cursor, seen_tables,
                source_project_id if cross_project else None, owner_project_id,
                member_user_ids, id_maps,
                _backup_project_id(source_project_id, chat_context, owner_project_id, project_id),
            )
        #
        timer.mark("remap")
        summary["applied_tables"] = sorted(seen_tables)
        summary["skipped_tables"] = sorted(skipped_tables)
        summary["replaced_tables"] = sorted(replaced_tables)
        #
        if dry_run:
            dbapi_connection.rollback()
            if hasattr(attachment_handler, "cleanup"):
                attachment_handler.cleanup()
        else:
            dbapi_connection.commit()
            if hasattr(attachment_handler, "release_unused"):
                attachment_handler.release_unused()
        timer.mark("commit")
        timer.log(schema, "dry run" if dry_run else "applied")
    except Exception as exc:
        timer.log(schema, "failed")
        dbapi_connection.rollback()
        # Files uploaded for messages that were never committed
        if hasattr(attachment_handler, "cleanup"):
            attachment_handler.cleanup()
        if _is_lock_timeout(exc):
            raise ValueError(LOCK_ERROR) from exc
        raise
    finally:
        cursor.close()
    #
    return summary


def existing_conversations(dbapi_connection, schema, existing):
    """ uuids of the conversations the target has: the chat merge skips them """
    if "chat_conversations" not in existing:
        return set()
    with dbapi_connection.cursor() as cursor:
        cursor.execute("select uuid::text from {}.chat_conversations".format(_quote(schema)))
        uuids = {row[0] for row in cursor.fetchall()}
    dbapi_connection.rollback()
    return uuids


def _is_lock_timeout(error):
    lock_error = getattr(psycopg2.errors, "LockNotAvailable", None)  # pylint: disable=E1101
    while error is not None:
        if lock_error is not None and isinstance(error, lock_error):
            return True
        error = error.__cause__
    return False


def pg_dump_schema(head):
    """ The schema a pg_dump artifact recreates, or None

    A plain pg_dump carries its own CREATE SCHEMA and fully qualified names, so
    it can only ever rebuild the schema it was taken from.
    """
    for pattern in (CREATE_SCHEMA_RE, SCHEMA_COMMENT_RE, QUALIFIED_TABLE_RE):
        match = pattern.search(head)
        if match is None:
            continue
        #
        for value in match.groups():
            if value:
                return value.strip()
    #
    return None


def filter_unknown_settings(open_chunks, known_settings):
    """ Comment out preamble SETs the target server does not know

    pg_dump writes the client's own defaults into the artifact preamble, so a
    dump taken with newer client tools carries parameters an older server has
    never heard of (transaction_timeout, added in 17) - and under
    --single-transaction with ON_ERROR_STOP that kills the whole restore.

    Only the preamble is rewritten: filtering stops at the first line that is
    not blank, a comment, a psql meta command, a SET or a set_config() call, so
    COPY data and function bodies pass through byte for byte. Returns the
    wrapped opener and the list the dropped names are collected into.
    """
    dropped = []
    #
    def opener():  # pylint: disable=R0912
        in_preamble = True
        pending = b""
        #
        for chunk in open_chunks():
            if isinstance(chunk, str):
                chunk = chunk.encode("utf-8")
            #
            if not in_preamble:
                yield chunk
                continue
            #
            data = pending + chunk
            pending = b""
            #
            while in_preamble:
                newline = data.find(b"\n")
                if newline < 0:
                    pending = data
                    data = b""
                    break
                #
                line = data[:newline + 1]
                data = data[newline + 1:]
                #
                match = PREAMBLE_SET_RE.match(line)
                if match is not None:
                    name = match.group(1).decode("utf-8", "replace").lower()
                    if name in known_settings:
                        yield line
                        continue
                    if name not in dropped:
                        dropped.append(name)
                    yield b"-- unknown to the target server, dropped: " + line
                    continue
                #
                if PREAMBLE_LINE_RE.match(line):
                    yield line
                    continue
                #
                in_preamble = False
                data = line + data
            #
            if not in_preamble and data:
                yield data
        #
        if pending:
            yield pending
    #
    return opener, dropped


def run_psql(  # pylint: disable=R0913,R0914
        open_chunks, schema, host, port, user, password, database,
        dry_run=False, extra_args=(), known_settings=None, lock_timeout=None,
):
    """ Feed a pg_dump artifact to psql inside a single transaction

    lock_timeout bounds how long psql waits for the locks of the schema it rebuilds.
    """
    import os  # pylint: disable=C0415
    import tempfile  # pylint: disable=C0415
    import subprocess  # pylint: disable=C0415
    #
    command = [
        "psql",
        "--host={}".format(host),
        "--port={}".format(port),
        "--username={}".format(user),
        "--dbname={}".format(database),
        "--quiet",
        "--no-psqlrc",
        "--single-transaction",
        "--variable=ON_ERROR_STOP=1",
    ]
    command.extend(extra_args)
    #
    dropped_settings = []
    if known_settings:
        open_chunks, dropped_settings = filter_unknown_settings(open_chunks, known_settings)
    #
    prologue = "SET search_path TO {}, public;\n".format(_quote(schema))
    epilogue = "\n\\echo restore rolled back (dry run)\nROLLBACK;\n" if dry_run else ""
    #
    environment = dict(os.environ)
    environment["PGPASSWORD"] = password or ""
    if lock_timeout:
        # A session setting: a SET in the dump preamble is filtered like any other
        environment["PGOPTIONS"] = "{} -c lock_timeout={}".format(
            environment.get("PGOPTIONS", ""), lock_timeout,
        ).strip()
    #
    # NOTE: psql output goes to spool files, not pipes. We write the whole
    # artifact to stdin before reading anything back, so a pipe would let psql
    # fill its ~64K stdout/stderr buffer (NOTICE storm, ON_ERROR_STOP abort)
    # and block on write while we block on write - a deadlock that, under
    # gevent, parks the request greenlet forever.
    #
    with tempfile.TemporaryFile() as output_spool, tempfile.TemporaryFile() as error_spool:
        process = subprocess.Popen(  # pylint: disable=R1732
            command,
            stdin=subprocess.PIPE,
            stdout=output_spool,
            stderr=error_spool,
            env=environment,
        )
        #
        written = 0
        #
        try:
            try:
                process.stdin.write(prologue.encode("utf-8"))
                #
                for chunk in open_chunks():
                    if isinstance(chunk, str):
                        chunk = chunk.encode("utf-8")
                    # counted before the write: a psql that already died leaves
                    # bytes_sent showing what was attempted, not zero
                    written += len(chunk)
                    process.stdin.write(chunk)
                #
                if epilogue:
                    process.stdin.write(epilogue.encode("utf-8"))
            except BrokenPipeError:
                log.error("psql closed its input early")
            finally:
                try:
                    process.stdin.close()
                except BrokenPipeError:
                    pass
            #
            return_code = process.wait()
        finally:
            if process.poll() is None:
                process.kill()
                process.wait()
        #
        output_spool.seek(0)
        stdout = output_spool.read().decode("utf-8", "replace")
        error_spool.seek(0)
        stderr = error_spool.read().decode("utf-8", "replace")
    #
    return {
        "target_schema": schema,
        "dry_run": bool(dry_run),
        "bytes_sent": written,
        "dropped_settings": dropped_settings,
        "return_code": return_code,
        "stdout": stdout[-4000:],
        "stderr": stderr[-4000:],
    }
