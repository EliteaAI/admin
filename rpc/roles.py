from collections import defaultdict
from typing import Optional, List

from flask import g

from tools import rpc_tools, db, db_tools, auth

from pylon.core.tools import web, log

from ..utils.private_project import private_owner_id


def _scim_guards(module):
    """ SCIM project protection (#5202); None when SCIM provisioning is off. RPCs are bound to the
        module, not to this class, so helpers must be plain functions """
    scim = getattr(module, "scim", None)
    return scim.guards if scim is not None else None


def _refuse_removing_synced(module, project_id, user_ids, roles=None):
    """ Members the SCIM sync added may only be removed by the sync (roles None: removal, [] too) """
    guards = _scim_guards(module)
    if guards is not None and guards.refusal(project_id, user_ids, roles) is not None:
        from ..utils.scim.guards import ScimManagedError  # pylint: disable=C0415
        raise ScimManagedError()


def _owner_only_admin(module, project_id, user_id, role_names):
    """ In a private project only its verified owner may hold admin (#7507); anyone else gets the rest """
    if "admin" not in role_names:
        return role_names
    #
    rpc = module.context.rpc_manager.timeout(5)
    # Let a failed kind lookup raise: stripping admin there would silently demote team project admins
    kind = rpc.projects_get_project_kind(project_id)
    if kind != "personal":
        return role_names
    #
    try:
        # Not required to be a member yet: creating a private project adds its owner through this call
        owner_id = rpc.projects_get_private_project_owner(project_id, require_member=False)
    except Exception:  # pylint: disable=W0703
        log.exception("Cannot verify the owner of project %s; admin not granted to user %s", project_id, user_id)
        owner_id = None
    #
    if owner_id is not None and int(owner_id) == int(user_id):
        return role_names
    #
    log.warning("Admin not granted in private project %s to non-owner user %s", project_id, user_id)
    return [name for name in role_names if name != "admin"]


def _audit_ctx(module, audit_ctx):
    """ The caller's audit context, else the current request's / System (#7504) """
    return audit_ctx if audit_ctx is not None else module.lifecycle_audit_ctx()


class RPC:

    #
    # project_role
    #

    @web.rpc("admin_get_roles", "get_roles")
    def get_roles(self, project_id: int, **kwargs) -> list[dict]:
        return auth.list_project_roles(project_id)

    @web.rpc("admin_get_role", "get_role")
    def get_role(self, project_id: int, role_name: str, **kwargs) -> Optional[dict]:
        return auth.get_project_role(project_id, name=role_name)

    @web.rpc("admin_add_role", "add_role")
    def add_role(self, project_id: int, role_names: list[str], **kwargs) -> dict:
        last_role = None
        for role_name in role_names:
            role_id = auth.add_project_role(project_id, role_name)
            last_role = auth.get_project_role(project_id, id_=role_id)
        return last_role

    @web.rpc("admin_delete_role", "delete_role")
    def delete_role(self, project_id: int, role_name: str, audit_ctx=None, **kwargs) -> bool:
        auth.delete_project_role(project_id, name=role_name, audit_ctx=_audit_ctx(self, audit_ctx))
        return True

    @web.rpc("admin_update_role_name", "update_role_name")
    def update_role_name(self, project_id: int, role_name: str, new_role_name: str, **kwargs) -> bool:
        role = auth.get_project_role(project_id, name=role_name)
        if role:
            auth.update_project_role(project_id, role['id'], new_role_name)
        return True

    #
    # project_role_permission
    #

    @web.rpc("admin_get_permissions", "get_permissions")
    def get_permissions(self, project_id: int, **kwargs) -> list[dict]:
        roles = auth.list_project_roles(project_id)
        project_role_names = {r['name'] for r in roles}
        central_permissions = auth.get_permissions(mode='default')
        return [p for p in central_permissions if p['name'] in project_role_names]

    @web.rpc("admin_set_permission_for_role", "set_permission_for_role")
    def set_permission_for_role(
            self, project_id: int, role_name: str, permission: str
    ) -> None:
        pass

    @web.rpc("admin_set_permissions_for_role", "set_permissions_for_role")
    def set_permissions_for_role(
            self, project_id: int, role_name: str, permissions: List[str],
            session=None, commit: bool = True
    ) -> None:
        pass

    @web.rpc("admin_get_permissions_for_role", "get_permissions_for_role")
    def get_permissions_for_role(
            self, project_id: int, role_name: str,
    ) -> List[str]:
        return [p['permission'] for p in auth.get_permissions(mode='default') if p['name'] == role_name]

    @web.rpc("admin_add_permissions_for_role", "add_permissions_for_role")
    def add_permissions_for_role(
            self, project_id: int, role_name: str, permissions: List[str],
    ) -> bool:
        return True

    @web.rpc("admin_remove_permission_from_role", "remove_permission_from_role")
    def remove_permission_from_role(
            self, project_id: int, role_name: str, permission: str
    ) -> bool:
        return True

    #
    # project_user_role
    #

    @web.rpc("admin_add_user_to_project", "add_user_to_project")
    def add_user_to_project(self, project_id: int, user_id: int, role_names: list[str],
                            audit_ctx=None, **kwargs) -> bool:
        audit_ctx = _audit_ctx(self, audit_ctx)
        role_names = _owner_only_admin(self, project_id, user_id, role_names)
        user_roles = auth.list_project_user_roles(project_id, user_id)
        existing_role_ids = {r['role_id'] for r in user_roles}
        for role_name in role_names:
            role = auth.get_project_role(project_id, name=role_name)
            if role and role['id'] not in existing_role_ids:
                auth.add_project_user_role(project_id, user_id, role['id'], audit_ctx=audit_ctx)
        return True

    @web.rpc("admin_remove_users_from_project", "remove_users_from_project")
    def remove_users_from_project(self, project_id: int, user_ids: list[int], scim_sync: bool = False,
                                  system_cleanup: bool = False, audit_ctx=None,
                                  return_removed_ids: bool = False, **kwargs) -> bool | list[int]:
        """ scim_sync, system_cleanup (a platform task deleting the user): may remove members synced from SCIM """
        user_ids = list(dict.fromkeys(user_ids))
        if not user_ids:
            return [] if return_removed_ids else True
        if not (scim_sync or system_cleanup):
            _refuse_removing_synced(self, project_id, user_ids)
        if not system_cleanup:
            owner_id = private_owner_id(self, project_id)
            if owner_id is not None and owner_id in [int(i) for i in user_ids]:
                log.warning("Owner %s not removed from private project %s", owner_id, project_id)
                user_ids = [i for i in user_ids if int(i) != owner_id]
                if not user_ids:
                    return [] if return_removed_ids else True
        audit_ctx = _audit_ctx(self, audit_ctx)
        removed_ids = []
        for user_id in user_ids:
            if return_removed_ids:
                if auth.update_project_user_roles(project_id, user_id, [], audit_ctx=audit_ctx, return_removed=True):
                    removed_ids.append(user_id)
            else:
                auth.update_project_user_roles(project_id, user_id, [], audit_ctx=audit_ctx)
        # Fired here rather than at each call site: the user-deletion cascade tasks reach
        # this RPC directly, and subscribers' per-project cleanup must run for them too.
        log.info("[admin_roles] firing user_removed_from_project project_id=%s user_ids=%s", project_id, user_ids)
        self.context.event_manager.fire_event(
            "user_removed_from_project",
            {'project_id': project_id, 'user_ids': list(user_ids)},
        )
        return removed_ids if return_removed_ids else True

    @web.rpc("admin_get_permissions_in_project", "get_permissions_in_project")
    def get_permissions_in_project(self, project_id: int, user_id: int, **kwargs) -> set[str]:
        return auth.get_project_user_permissions(project_id, user_id)

    @web.rpc("admin_get_users_ids_in_project", "get_users_ids_in_project")
    def get_users_ids_in_project(self, project_id: int, filter_system_user: bool = False, **kwargs) -> list[int]:
        users = auth.list_project_users(project_id)
        if filter_system_user:
            system_user = self.get_project_system_user(project_id)
            if system_user and int(system_user['id']) in users:
                users.remove(int(system_user['id']))
        return users

    @web.rpc("admin_get_users_roles_in_project", "get_users_roles_in_project")
    def get_users_roles_in_project(self, project_id: int, filter_system_user: bool = False, **kwargs) -> dict[list]:
        user_roles_data = auth.list_project_user_roles(project_id)
        roles_data = auth.list_project_roles(project_id)
        role_map = {r['id']: r['name'] for r in roles_data}

        user_roles = defaultdict(list)
        for ur in user_roles_data:
            if ur['role_id'] in role_map:
                user_roles[ur['user_id']].append(role_map[ur['role_id']])

        if filter_system_user:
            system_user = self.get_project_system_user(project_id)
            if system_user and int(system_user['id']) in user_roles:
                del user_roles[int(system_user['id'])]
        return user_roles

    @web.rpc("update_roles_for_user", "admin_update_roles_for_user")
    def update_roles_for_user(self, project_id: int, user_ids: List[int], new_roles: List[str],
                              audit_ctx=None, **kwargs) -> bool:
        _refuse_removing_synced(self, project_id, user_ids, roles=list(new_roles))
        audit_ctx = _audit_ctx(self, audit_ctx)
        roles_data = auth.list_project_roles(project_id)
        role_name_map = {r['name']: r['id'] for r in roles_data}
        owner_id = private_owner_id(self, project_id) if "admin" not in new_roles else None

        for user_id in user_ids:
            if owner_id is not None and int(user_id) == owner_id:
                log.warning("Owner %s keeps their roles in private project %s", owner_id, project_id)
                continue
            user_roles = _owner_only_admin(self, project_id, user_id, list(new_roles))
            # Dropping admin must not turn a role change into a removal from the project
            if new_roles and not user_roles:
                continue
            target_role_ids = [role_name_map[name] for name in user_roles if name in role_name_map]
            auth.update_project_user_roles(project_id, user_id, target_role_ids, audit_ctx=audit_ctx)
        return True

    @web.rpc("admin_get_user_roles", "get_user_roles")
    def get_user_roles(self, project_id: int, user_id: int) -> list[dict]:
        assert project_id is not None, 'project_id cannot be None'
        user_roles_data = auth.list_project_user_roles(project_id, user_id)
        my_role_ids = {ur['role_id'] for ur in user_roles_data}
        roles_data = auth.list_project_roles(project_id)
        return [r for r in roles_data if r['id'] in my_role_ids]

    @web.rpc("admin_check_user_is_admin", "check_user_is_admin")
    def check_user_is_admin(self, project_id: int, user_id: int) -> bool:
        user_roles_data = auth.list_project_user_roles(project_id, user_id)
        my_role_ids = {ur['role_id'] for ur in user_roles_data}
        roles_data = auth.list_project_roles(project_id)
        for r in roles_data:
            if r['id'] in my_role_ids and 'admin' in r['name'].lower():
                return True
        return False

    @web.rpc('admin_check_user_in_project', 'check_user_in_project')
    def check_user_in_project(self, project_id: int, user_id: Optional[int] = None, **kwargs) -> bool:
        if not user_id:
            log.info('User is None. Trying to get user from flask.g ...')
            try:
                user_id = int(g.auth.id)
            except (AttributeError, TypeError, ValueError):
                return False
        return auth.check_user_in_project(project_id, user_id)

    @web.rpc('admin_check_user_in_projects', 'check_user_in_projects')
    def check_user_in_projects(self, project_ids: list[int], user_id: Optional[int] = None, **kwargs) -> list[int]:
        if not user_id:
            log.info('User is None. Trying to get user from flask.g ...')
            try:
                user_id = int(g.auth.id)
            except (AttributeError, TypeError, ValueError):
                return []
        return auth.check_user_in_projects(project_ids, user_id)

    @web.rpc('admin_list_user_project_ids', 'list_user_project_ids')
    def list_user_project_ids(self, user_id: Optional[int] = None, **kwargs) -> list[int]:
        if not user_id:
            try:
                user_id = int(g.auth.id)
            except (AttributeError, TypeError, ValueError):
                return []
        return auth.list_user_project_ids(user_id)

    @web.rpc('admin_get_user_private_project', 'get_user_private_project')
    def get_user_private_project(self, user_id: int, **kwargs) -> Optional[dict]:
        from plugins.projects.models.project import Project
        from tools import db
        with db.with_project_schema_session(None) as session:
            project = session.query(Project).filter(
                Project.name == f"project_user_{user_id}"
            ).first()
            if not project:
                return None
        return project

    @web.rpc('admin_get_project_system_user', 'get_project_system_user')
    def get_project_system_user(self, project_id: int, **kwargs) -> Optional[dict]:
        from tools import project_constants as pc
        try:
            return auth.get_user(email=pc['PROJECT_USER_EMAIL_TEMPLATE'].format(project_id))
        except (RuntimeError):
            ...
        return

    @web.rpc('admin_get_distinct_user_ids', 'get_distinct_user_ids')
    def get_distinct_user_ids(self, project_id: int, **kwargs) -> List[int]:
        return auth.list_project_users(project_id)
