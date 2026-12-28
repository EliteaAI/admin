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
from tools import auth, api_tools, register_openapi  # pylint: disable=E0401

from ...utils.private_project import private_owner_id


class ProjectAPI(api_tools.APIModeHandler):
    pass


class API(api_tools.APIBase):  # pylint: disable=R0903
    url_params = [
        '<int:project_id>',
        '<string:mode>/<int:project_id>'
    ]
    mode_handlers = {
        'default': ProjectAPI,
    }

    @register_openapi(
        name="Leave Private Project",
        description="Remove yourself from another user's private project.",
        parameters=[
            {"name": "project_id", "in": "path", "schema": {"type": "integer"},
             "description": "Project identifier."},
        ],
    )
    @auth.decorators.check_api({
        "permissions": ["configuration.users.users.view"],
        "recommended_roles": {
            "default": {"admin": True, "viewer": True, "editor": True},
        }})
    @api_tools.endpoint_metrics
    def delete(self, project_id: int, **kwargs):
        user_id = auth.current_user()["id"]
        owner_id = private_owner_id(self.module, project_id)
        if owner_id is None or owner_id == user_id:
            return {"message": "Only a user added to a private project can leave it"}, 403
        self.module.remove_users_from_project(
            project_id, [user_id], audit_ctx=self.module.lifecycle_audit_ctx(),
        )
        return {"msg": "you have left the project"}, 204
