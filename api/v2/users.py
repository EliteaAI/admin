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
import datetime
import json

from flask import request

try:
    from pydantic.v1 import ValidationError
except:  # pylint: disable=W0702
    from pydantic import ValidationError

from pylon.core.tools import log  # pylint: disable=E0611,E0401,W0611
from tools import auth, api_tools, register_openapi  # pylint: disable=E0401

from ...models.pd.user_input_field import UserInputFieldPD
from ...utils import validate_role_assignment, get_role_validation_error
from ...utils.project_membership_notifications import notify_project_membership_change


LIMIT_ERROR = "limit must be a whole number from 1 to 100"


def _scim_guards(module):
    """ utils.scim.guards.Guards; read through the module so this file needs no SCIM import (#5202) """
    scim = getattr(module, "scim", None)
    return scim.guards if scim is not None else None


def _scim_refusal(module, project_id, user_ids, roles=None):
    guards = _scim_guards(module)
    return guards.refusal(project_id, user_ids, roles) if guards is not None else None

SELF_REMOVAL_CODE = "admin_self_removal"
SELF_REMOVAL_MESSAGE = "You cannot remove yourself from the project while you have the admin role"
ADMIN_ROLE_NAME = "admin"


def _self_removal_refusal(module, project_id, user_ids):
    """ 403 when an admin removes themselves: the project could be left without anyone to manage it.
        ``code`` and ``message`` are what the UI reads to show the reason """
    actor_id = auth.current_user()["id"]
    if actor_id not in user_ids:
        return None
    roles = module.get_user_roles(project_id, actor_id)
    if not any(str(role["name"]).lower() == ADMIN_ROLE_NAME for role in roles):
        return None
    log.warning("Admin %s tried to remove themselves from project %s", actor_id, project_id)
    return {"code": SELF_REMOVAL_CODE, "message": SELF_REMOVAL_MESSAGE}, 403


OFFSET_ERROR = "offset must be a whole number, 0 or more"


def _is_whole(value):
    return value.isascii() and value.isdigit()


def _parse_page_args(args):
    """Return (limit, offset, error); limit is None when the request has no limit (R1.4)."""
    raw_limit = args.get("limit")
    if raw_limit is None:
        return None, 0, None
    if not _is_whole(raw_limit) or not 1 <= int(raw_limit) <= 100:
        return None, 0, LIMIT_ERROR
    raw_offset = args.get("offset", "0")
    if not _is_whole(raw_offset):
        return None, 0, OFFSET_ERROR
    limit, offset = int(raw_limit), int(raw_offset)
    return limit, offset, None


class AdminAPI(api_tools.APIModeHandler):
    pass


class ProjectAPI(api_tools.APIModeHandler):
    pass


class API(api_tools.APIBase):  # pylint: disable=R0903
    url_params = [
        '<int:project_id>',
        '<string:mode>/<int:project_id>'
    ]
    mode_handlers = {
        'default': ProjectAPI,
        'administration': AdminAPI,
    }

    @register_openapi(
        name="List Project Users",
        description="List users and their roles in a project.",
        parameters=[
            {"name": "project_id", "in": "path", "schema": {"type": "integer"},
             "description": "Project identifier."},
        ],
    )
    @auth.decorators.check_api({
        "permissions": ["configuration.users.users.view"],
        "recommended_roles": {
            "administration": {"admin": True, "viewer": False, "editor": True},
            "default": {"admin": True, "viewer": True, "editor": True},
        }})
    @api_tools.endpoint_metrics
    def get(self, project_id: int, **kwargs):
        limit, offset, error = _parse_page_args(request.args)
        if error:
            return {"msg": error}, 400
        project_users = self.module.get_users_roles_in_project(project_id, filter_system_user=True)
        if not project_users:
            # auth.list_users treats an empty id set as "no filter" and returns every platform user
            guards = _scim_guards(self.module)
            return {
                "total": 0,
                "rows": [],
                "scim_managed": guards is not None and guards.is_linked(project_id),
            }, 200
        all_users = auth.list_users(user_ids=set(project_users.keys()))

        needle = request.args.get("query", "").strip().casefold()
        match_roles = request.args.get("match_roles", "").strip().lower() == "true"
        if needle:
            all_users = [u for u in all_users
                         if needle in (u.get("name") or "").casefold()
                         or needle in (u.get("email") or "").casefold()
                         or (match_roles and any(
                             needle in role.casefold() for role in project_users.get(u["id"], [])))]
        total = len(all_users)

        all_users.sort(key=lambda u: ((u.get("name") or "").casefold(), u["id"]))
        result = all_users if limit is None else all_users[offset:offset + limit]

        try:
            social_data: list = self.module.context.rpc_manager.call.social_get_users(
                {u['id'] for u in result})
        except KeyError:
            social_data = []

        avatar_map = {i['user_id']: i.get('avatar') for i in social_data}

        guards = _scim_guards(self.module)
        synced = guards.synced_user_ids(project_id) if guards is not None else frozenset()
        for user in result:
            user['roles'] = project_users.get(user['id'], [])
            user['scim_synced'] = user['id'] in synced
            for key, value in user.items():
                if isinstance(value, datetime.datetime):
                    user[key] = value.isoformat(timespec='seconds')
            user['avatar'] = avatar_map.get(user['id'])

        return {
            "total": total,
            "rows": result,
            "scim_managed": guards is not None and guards.is_linked(project_id),
        }, 200

    @register_openapi(
        name="Add Users to Project",
        description="Add users to a project by email with specified roles.",
        parameters=[
            {"name": "project_id", "in": "path", "schema": {"type": "integer"},
             "description": "Project identifier."},
        ],
    )
    @auth.decorators.check_api({
        "permissions": ["configuration.users.users.create"],
        "recommended_roles": {
            "administration": {"admin": True, "viewer": False, "editor": False},
            "default": {"admin": True, "viewer": False, "editor": False},
        }})
    @api_tools.endpoint_metrics
    def post(self, project_id: int, **kwargs):
        user_emails = request.json["emails"]
        user_roles = request.json["roles"]

        is_valid, invalid_roles = validate_role_assignment(user_roles)
        if not is_valid:
            return get_role_validation_error(invalid_roles)

        actor_id = auth.current_user()["id"]
        results = []
        for user_email in user_emails:
            try:
                UserInputFieldPD(user_email=user_email)
            except ValidationError as e:
                results.append({'msg': e.errors()[0]["msg"], 'status': 'error'})
                continue
            result = self.module.context.rpc_manager.call.add_user_to_project_or_create(
                user_email, project_id, user_roles, audit_ctx=self.module.lifecycle_audit_ctx())
            results.append(result)
        added_ids = {r['id'] for r in results if r.get('status') == 'ok'}
        has_errors = any(r.get('status') == 'error' for r in results)
        self.module.context.event_manager.fire_event(
            "user_added_to_project", {'project_id': project_id, 'user_ids': added_ids},
        )
        notify_project_membership_change(
            self.module,
            project_id,
            added_ids,
            "user_was_added_to_some_project_as_teammate",
            actor_id=actor_id,
            roles=user_roles,
        )
        return results, 400 if has_errors else 200

    @register_openapi(
        name="Update User Roles in Project",
        description="Update roles for one or more users in a project.",
        parameters=[
            {"name": "project_id", "in": "path", "schema": {"type": "integer"},
             "description": "Project identifier."},
        ],
    )
    @auth.decorators.check_api({
        "permissions": ["configuration.users.users.edit"],
        "recommended_roles": {
            "administration": {"admin": True, "viewer": False, "editor": False},
            "default": {"admin": True, "viewer": False, "editor": False},
        }})
    @api_tools.endpoint_metrics
    def put(self, project_id: int, **kwargs):
        user_ids = request.json.get("ids", [])
        user_id = request.json.get("id")

        if user_id:
            if user_ids:
                return {'msg': 'You cannot pass both "id" and "ids" at the same time'}, 400
            user_ids.append(user_id)

        new_user_roles = request.json["roles"]

        is_valid, invalid_roles = validate_role_assignment(new_user_roles)
        if not is_valid:
            return get_role_validation_error(invalid_roles)

        refusal = _scim_refusal(self.module, project_id, user_ids, roles=list(new_user_roles))
        if refusal:
            return refusal
        # An empty role list removes the user from the project, so it is a removal like the DELETE below
        if not new_user_roles:
            refusal = _self_removal_refusal(self.module, project_id, user_ids)
            if refusal:
                return refusal
        result = self.module.context.rpc_manager.call.update_roles_for_user(
            project_id, user_ids, new_user_roles, audit_ctx=self.module.lifecycle_audit_ctx())
        return {'msg': f'roles updated' if result else 'something is wrong'}, 200

    @register_openapi(
        name="Remove Users from Project",
        description="Remove users from a project.",
        parameters=[
            {"name": "project_id", "in": "path", "schema": {"type": "integer"},
             "description": "Project identifier."},
            {"name": "id[]", "in": "query", "schema": {"type": "string"},
             "description": "Comma-separated user IDs to remove."},
        ],
    )
    @auth.decorators.check_api({
        "permissions": ["configuration.users.users.delete"],
        "recommended_roles": {
            "administration": {"admin": True, "viewer": False, "editor": False},
            "default": {"admin": True, "viewer": False, "editor": False},
        }})
    @api_tools.endpoint_metrics
    def delete(self, project_id: int, **kwargs):
        try:
            delete_ids = list(dict.fromkeys(map(int, request.args["id[]"].split(','))))
        except TypeError:
            return 'IDs must be integers', 400
        refusal = _scim_refusal(self.module, project_id, delete_ids)
        if refusal:
            return refusal
        refusal = _self_removal_refusal(self.module, project_id, delete_ids)
        if refusal:
            return refusal
        # remove_users_from_project fires user_removed_from_project itself.
        removed_ids = self.module.remove_users_from_project(
            project_id,
            delete_ids,
            audit_ctx=self.module.lifecycle_audit_ctx(),
            return_removed_ids=True,
        )
        if isinstance(removed_ids, list):
            notify_project_membership_change(
                self.module,
                project_id,
                removed_ids,
                "user_was_removed_from_project",
            )
        else:
            log.warning(
                "Detailed project removal results unavailable; skipping membership notifications project_id=%s",
                project_id,
            )
        return {'msg': 'users successfully removed'}, 204
