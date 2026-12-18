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

""" API """

import re
import datetime

import flask  # pylint: disable=E0401

from pylon.core.tools import log  # pylint: disable=E0611,E0401

from tools import auth, api_tools, register_openapi  # pylint: disable=E0401
from tools import context  # pylint: disable=E0401
from tools import constants as c  # pylint: disable=E0401

from ...utils import backup_crypto
from ...utils import chat_backup
from ...utils import skill_files_backup
from ...utils.project_backup import iter_project_backup_sql, iter_pg_dump

PROMPT_LIB_MODE = "prompt_lib"

FULL_MODE_PERMISSION = "projects.projects.backup.full"

PROJECT_DOWNLOAD_PERMISSION = "models.project_backup.download"

SAFE_MODES = ("safe", "sanitized", "default")
FULL_MODES = ("full", "raw", "as_is")

FALSE_VALUES = ("0", "false", "no", "off")


def _slugify(value):
    slug = re.sub(r"[^0-9a-zA-Z]+", "-", str(value or "")).strip("-").lower()
    return slug[:48] or "project"


def _safe_stream(connection, project_id, schema, project_name, exclude_tables, chats=None):
    """ Generate the redacted SQL dump, releasing the connection at the end """
    chats = chats or {}
    #
    def generate():
        try:
            for chunk in iter_project_backup_sql(
                    connection,
                    project_id=project_id,
                    schema=schema,
                    project_name=project_name,
                    safe_mode=True,
                    extra_excluded_tables=exclude_tables,
                    included_tables=chats.get("tables", ()),
                    row_filters=chats.get("row_filters"),
                    header_extra=chats.get("header"),
            ):
                yield chunk.encode("utf-8")
        except Exception as exc:  # pylint: disable=W0703
            log.exception("project_backup: safe export failed for %s", schema)
            yield b"\nROLLBACK;\n-- export failed\n"
        finally:
            try:
                connection.rollback()
            except Exception:  # pylint: disable=W0703
                pass
            connection.close()
    #
    return generate()


def _full_stream(schema):
    """ Generate a raw pg_dump of the schema """
    return iter_pg_dump(
        schema=schema,
        host=c.POSTGRES_HOST,
        port=c.POSTGRES_PORT,
        user=c.POSTGRES_USER,
        password=c.POSTGRES_PASSWORD,
        database=c.POSTGRES_DB,
    )


# A backup key the operator set but can not be used: the detail goes to the log only
ENCRYPTION_MISCONFIGURED = "backup encryption is misconfigured on this setup, contact the administrator"


def error_status(error):
    """ HTTP status of a resolve_encryption error """
    return 500 if error == ENCRYPTION_MISCONFIGURED else 400


def resolve_encryption(policy, plain_requested=False):
    """ Decide whether this download is encrypted: (encrypt, key, error) """
    if policy == backup_crypto.POLICY_DISABLED:
        return False, None, None
    #
    if plain_requested:
        if policy == backup_crypto.POLICY_REQUIRED:
            return False, None, "unencrypted backups are not allowed on this setup"
        return False, None, None
    #
    try:
        key = backup_crypto.export_key()
    except backup_crypto.BackupKeyError as exc:
        log.error("project_backup: %s", exc)
        return False, None, ENCRYPTION_MISCONFIGURED
    #
    if key is None:
        if policy == backup_crypto.POLICY_REQUIRED:
            return False, None, "neither BACKUP_ENCRYPTION_KEY nor SECRETS_MASTER_KEY is configured, " \
                                "backups can not be encrypted"
        # A setup without any key keeps working as before
        log.warning(
            "project_backup: no backup encryption key is set, exporting unencrypted",
        )
        return False, None, None
    #
    return True, key, None


def _storage_client(project_id):
    from tools import MinioClient  # pylint: disable=E0401,C0415
    return MinioClient.from_project_id(project_id)


def _read_chat_scope(connection, project_id, schema, user_id, with_sizes):
    """ Chats and attachment files a backup with chats carries """
    with connection.cursor() as cursor:
        scope = chat_backup.resolve_chat_scope(cursor, schema, user_id)
    #
    if with_sizes and scope["attachments"]:
        try:
            client = _storage_client(project_id)
            chat_backup.attach_file_sizes(scope["attachments"], client.list_files)
        except Exception:  # pylint: disable=W0703
            log.exception("project_backup: failed to list attachment files of project %s", project_id)
            for item in scope["attachments"]:
                item.setdefault("size", 0)
                item.setdefault("status", chat_backup.ATTACHMENT_MISSING)
    return scope


def _read_skill_files(connection, schema):
    """ Skill file objects the project's skill versions reference """
    with connection.cursor() as cursor:
        return skill_files_backup.resolve_skill_files(cursor, schema)


def _zip_stream(project_id, sql_stream, info, attachments, skill_files):  # pylint: disable=R0913
    """ Archive with the SQL backup, the attachment and skill files and the manifest """
    client = _storage_client(project_id)
    #
    def read_file(bucket, name):
        return client.download_file(bucket, name, project_id=project_id)
    #
    def read_skill_file(sha256):
        return client.download_file(skill_files_backup.SKILL_FILES_BUCKET, sha256, project_id=project_id)
    #
    def generate():
        try:
            yield from chat_backup.iter_backup_zip(
                info, sql_stream, attachments, read_file, skill_files, read_skill_file,
            )
        finally:
            sql_stream.close()
    #
    return generate()


def make_backup_response(  # pylint: disable=R0913,R0914,R0915
        project_id, safe_mode, exclude_tables, encrypt=False, master_key=None,
        include_chats=chat_backup.CHATS_NONE, user=None, include_skill_files=True,
):
    """ Resolve the project schema and return a streaming SQL download """
    from tools import project_constants as pc  # pylint: disable=E0401,C0415
    schema = pc["PROJECT_SCHEMA_TEMPLATE"].format(project_id)
    #
    connection = context.db.engine.raw_connection()
    #
    try:
        with connection.cursor() as cursor:
            cursor.execute(
                "select 1 from information_schema.schemata where schema_name = %s",
                (schema,),
            )
            if cursor.fetchone() is None:
                connection.close()
                return {"ok": False, "error": "project schema not found"}, 404
            #
            cursor.execute(
                'select name from {}."project" where id = %s'.format(c.POSTGRES_SCHEMA),
                (project_id,),
            )
            row = cursor.fetchone()
            project_name = row[0] if row else None
    except Exception:  # pylint: disable=W0703
        connection.close()
        log.exception("project_backup: failed to resolve project %s", project_id)
        return {"ok": False, "error": "failed to resolve project"}, 500
    #
    chats = None
    scope = None
    skill_files = []
    with_files = include_chats == chat_backup.CHATS_WITH_ATTACHMENTS
    excluded = {table.strip() for table in exclude_tables}
    if safe_mode:
        try:
            skill_files_backup.begin_backup_snapshot(connection, project_id)
        except Exception:  # pylint: disable=W0703
            connection.close()
            log.exception("project_backup: failed to start the snapshot of project %s", project_id)
            return {"ok": False, "error": "failed to resolve project"}, 500
    if safe_mode and include_skill_files and skill_files_backup.SKILL_FILES_TABLE not in excluded:
        try:
            skill_files = _read_skill_files(connection, schema)
        except Exception:  # pylint: disable=W0703
            connection.close()
            log.exception("project_backup: failed to resolve skill files of project %s", project_id)
            return {"ok": False, "error": "failed to resolve project skill files"}, 500
    if safe_mode and include_chats != chat_backup.CHATS_NONE:
        user_id = (user or {}).get("id")
        try:
            scope = _read_chat_scope(connection, project_id, schema, user_id, with_files)
        except Exception:  # pylint: disable=W0703
            connection.close()
            log.exception("project_backup: failed to resolve chats of project %s", project_id)
            return {"ok": False, "error": "failed to resolve project chats"}, 500
        #
        chats = {
            "tables": chat_backup.CHAT_BACKUP_TABLES,
            "row_filters": chat_backup.chat_row_filters(schema, user_id),
            "header": {
                "chats_included": include_chats,
                "chats_count": scope["chats_count"],
                "attachments_count": len(scope["attachments"]),
            },
        }
    #
    variant = "safe" if safe_mode else "full"
    if chats is not None:
        variant += "-chats-files" if with_files else "-chats"
    #
    as_zip = with_files or bool(skill_files)
    timestamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%d-%H%M%S")
    filename = "elitea-backup-{}-{}-{}-{}.{}".format(
        project_id, _slugify(project_name), variant, timestamp, "zip" if as_zip else "sql",
    )
    #
    mimetype = "application/zip" if as_zip else "application/sql"
    if encrypt:
        filename += backup_crypto.ENVELOPE_SUFFIX
        mimetype = backup_crypto.ENVELOPE_MIMETYPE
    #
    log.info(
        "project_backup_created: project %s (%s) in %s mode (encrypted=%s, chats_included=%s,"
        " chats=%s, attachments=%s, skill_files=%s)",
        project_id, schema, "safe" if safe_mode else "full", encrypt,
        include_chats if chats is not None else chat_backup.CHATS_NONE,
        scope["chats_count"] if scope else 0, len(scope["attachments"]) if scope else 0,
        len(skill_files),
    )
    #
    if safe_mode:
        stream = _safe_stream(connection, project_id, schema, project_name, exclude_tables, chats)
        if as_zip:
            scope = scope or {"chats_count": 0, "attachments": []}
            info = chat_backup.make_info(
                project_id, project_name,
                {"id": (user or {}).get("id"), "name": (user or {}).get("name")},
                include_chats if chats is not None else chat_backup.CHATS_NONE, scope, skill_files,
            )
            attachments = scope["attachments"] if with_files else []
            stream = _zip_stream(project_id, stream, info, attachments, skill_files)
    else:
        connection.close()
        stream = _full_stream(schema)
    #
    if encrypt:
        stream = backup_crypto.iter_encrypt(stream, master_key)
    #
    return flask.Response(
        stream,
        mimetype=mimetype,
        headers={
            "Content-Disposition": 'attachment; filename="{}"'.format(filename),
            "X-Content-Type-Options": "nosniff",
        },
    )


def _requested_exclude_tables():
    return [
        item for item in (flask.request.args.get("exclude_tables") or "").split(",")
        if item.strip()
    ]


def _plain_requested():
    return (flask.request.args.get("encrypt") or "").strip().lower() in FALSE_VALUES


def _requested_skill_files():
    """ Whether the include_skill_files query asks for the skill files, or None when it is not a known option """
    value = (flask.request.args.get("include_skill_files") or skill_files_backup.SkillFilesOption.ALL).strip().lower()
    try:
        return skill_files_backup.SkillFilesOption(value) is skill_files_backup.SkillFilesOption.ALL
    except ValueError:
        return None


def _requested_chats():
    """ include_chats query value, or None when it is not a known option """
    value = (flask.request.args.get("include_chats") or chat_backup.CHATS_NONE).strip().lower()
    return value if value in chat_backup.CHAT_OPTIONS else None


def make_chat_summary(project_id, user):
    """ Chats, attachments and skill files, and their size, a backup would carry """
    from tools import project_constants as pc  # pylint: disable=E0401,C0415
    schema = pc["PROJECT_SCHEMA_TEMPLATE"].format(project_id)
    connection = context.db.engine.raw_connection()
    try:
        with connection.cursor() as cursor:
            cursor.execute(
                "select 1 from information_schema.schemata where schema_name = %s", (schema,),
            )
            if cursor.fetchone() is None:
                return {"ok": False, "error": "project schema not found"}, 404
        scope = _read_chat_scope(connection, project_id, schema, (user or {}).get("id"), True)
        skill_files = _read_skill_files(connection, schema)
    except Exception:  # pylint: disable=W0703
        log.exception("project_backup: failed to summarize chats of project %s", project_id)
        return {"ok": False, "error": "failed to resolve project chats"}, 500
    finally:
        connection.close()
    #
    return {
        "ok": True, **chat_backup.summarize(scope),
        **skill_files_backup.summarize_stored_skill_files(skill_files, lambda: _storage_client(project_id)),
    }, 200


class AdminAPI(api_tools.APIModeHandler):  # pylint: disable=R0903
    """ API """

    @register_openapi(
        name="Download Project Backup",
        description="Download a SQL backup of a single project schema. "
                    "In the default 'safe' mode sensitive tables are skipped and "
                    "credential-bearing columns / JSON keys are redacted. "
                    "The 'full' mode returns a plain pg_dump of the schema as-is, "
                    "including DDL and any plaintext secrets, and requires the "
                    "'projects.projects.backup.full' permission. "
                    "A safe backup of a project with skill files is a ZIP that also "
                    "carries the stored skill files (.zip instead of .sql). "
                    "The artifact is encrypted with a key derived from this setup's "
                    "BACKUP_ENCRYPTION_KEY (SECRETS_MASTER_KEY when unset) and downloads as "
                    ".sql.enc or .zip.enc; it can only be restored where that key is configured.",
        parameters=[
            {"name": "project_id", "in": "path", "schema": {"type": "integer"},
             "description": "Project ID to back up."},
            {"name": "mode", "in": "query",
             "schema": {"type": "string", "enum": ["safe", "full"], "default": "safe"},
             "description": "safe (default, redacted, data only) or full (raw pg_dump)."},
            {"name": "exclude_tables", "in": "query", "schema": {"type": "string"},
             "description": "Comma-separated extra tables to skip (safe mode only)."},
            {"name": "encrypt", "in": "query",
             "schema": {"type": "boolean", "default": True},
             "description": "Pass false to download a plain .sql or .zip artifact instead of an "
                            "encrypted .sql.enc or .zip.enc one, e.g. to move a backup to a setup "
                            "that does not share the backup key. Refused when the "
                            "platform requires encrypted backups."},
            {"name": "include_skill_files", "in": "query",
             "schema": {"type": "string", "enum": [option.value for option in skill_files_backup.SkillFilesOption],
                        "default": skill_files_backup.SkillFilesOption.ALL.value},
             "description": "all (default) carries the stored skill files in a ZIP next to the SQL "
                            "backup; none leaves them out, so a restore into another project gives "
                            "skills whose files are listed but cannot be read."},
        ],
    )
    @auth.decorators.check_api({
        "permissions": ["projects.projects.backup.download"],
        "recommended_roles": {
            "administration": {"super_admin": True, "admin": False, "viewer": False, "editor": False},
            "default": {"super_admin": True, "admin": False, "viewer": False, "editor": False},
        }})
    def get(self, project_id: int, **kwargs):  # pylint: disable=R0911,R0914
        """ Process GET """
        _ = kwargs
        #
        requested_mode = (flask.request.args.get("mode") or "safe").strip().lower()
        #
        if requested_mode in SAFE_MODES:
            safe_mode = True
        elif requested_mode in FULL_MODES:
            safe_mode = False
        else:
            return {"ok": False, "error": "unknown mode"}, 400
        #
        if not safe_mode:
            current_permissions = auth.resolve_permissions(mode="administration")
            if not auth.has_access(current_permissions, [FULL_MODE_PERMISSION]):
                return {"ok": False, "error": "access_denied"}, 403
        #
        # Opting out of encryption stays here: this permission already grants a
        # raw pg_dump, so it exposes nothing new, and it is the way a backup
        # reaches a setup that does not share the backup key.
        #
        encrypt, master_key, error = resolve_encryption(
            backup_crypto.handler_policy(self), _plain_requested(),
        )
        if error is not None:
            return {"ok": False, "error": error}, error_status(error)
        #
        include_skill_files = _requested_skill_files()
        if include_skill_files is None:
            return {"ok": False, "error": "unknown include_skill_files option"}, 400
        #
        return make_backup_response(
            project_id, safe_mode, _requested_exclude_tables(), encrypt, master_key,
            include_skill_files=include_skill_files,
        )


class PromptLibAPI(api_tools.APIModeHandler):  # pylint: disable=R0903
    """ API """

    @register_openapi(
        name="Download Project Backup (project scope)",
        description="Download a redacted SQL backup of the current project schema. "
                    "Only the 'safe' mode is available here: sensitive tables are "
                    "skipped and credential-bearing columns / JSON keys are redacted. "
                    "Raw pg_dump exports are available in the administration API only. "
                    "A safe backup of a project with skill files is a ZIP that also "
                    "carries the stored skill files (.zip instead of .sql). "
                    "The artifact is encrypted with a key derived from this setup's "
                    "BACKUP_ENCRYPTION_KEY (SECRETS_MASTER_KEY when unset) and downloads as "
                    ".sql.enc or .zip.enc; it can only be restored where that key is configured.",
        parameters=[
            {"name": "project_id", "in": "path", "schema": {"type": "integer"},
             "description": "Project ID to back up."},
            {"name": "exclude_tables", "in": "query", "schema": {"type": "string"},
             "description": "Comma-separated extra tables to skip."},
            {"name": "include_chats", "in": "query",
             "schema": {"type": "string", "enum": list(chat_backup.CHAT_OPTIONS), "default": "none"},
             "description": "Also back up the project chats (team chats and the caller's own "
                            "private chats): without_attachments adds the chat tables to the "
                            "SQL backup, with_attachments downloads an encrypted ZIP with the "
                            "SQL backup, a manifest and the attachment files."},
            {"name": "include_skill_files", "in": "query",
             "schema": {"type": "string", "enum": [option.value for option in skill_files_backup.SkillFilesOption],
                        "default": skill_files_backup.SkillFilesOption.ALL.value},
             "description": "all (default) carries the stored skill files in a ZIP next to the SQL "
                            "backup; none leaves them out, so a restore into another project gives "
                            "skills whose files are listed but cannot be read."},
        ],
    )
    @auth.decorators.check_api({
        "permissions": [PROJECT_DOWNLOAD_PERMISSION],
        "recommended_roles": {
            "administration": {"super_admin": True, "admin": True, "viewer": False, "editor": True},
            "default": {"super_admin": True, "admin": True, "viewer": False, "editor": True},
        }})
    def get(self, project_id: int, **kwargs):
        """ Process GET """
        _ = kwargs
        #
        # Project scope never exposes the raw pg_dump: it carries DDL and any
        # plaintext credentials the safe mode redacts.
        #
        requested_mode = (flask.request.args.get("mode") or "safe").strip().lower()
        if requested_mode not in SAFE_MODES:
            return {"ok": False, "error": "only safe mode is available for projects"}, 403
        #
        # Project scope follows the platform policy: no opting out of encryption
        #
        encrypt, master_key, error = resolve_encryption(backup_crypto.handler_policy(self))
        if error is not None:
            return {"ok": False, "error": error}, error_status(error)
        #
        include_chats = _requested_chats()
        if include_chats is None:
            return {"ok": False, "error": "unknown include_chats option"}, 400
        #
        include_skill_files = _requested_skill_files()
        if include_skill_files is None:
            return {"ok": False, "error": "unknown include_skill_files option"}, 400
        #
        return make_backup_response(
            project_id, True, _requested_exclude_tables(), encrypt, master_key,
            include_chats=include_chats, user=auth.current_user(), include_skill_files=include_skill_files,
        )


class API(api_tools.APIBase):  # pylint: disable=R0903
    """ API """

    url_params = [
        "<string:mode>/<int:project_id>",
    ]

    mode_handlers = {
        'administration': AdminAPI,
        PROMPT_LIB_MODE: PromptLibAPI,
    }
