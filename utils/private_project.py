""" Private project ownership """


def private_owner_id(module, project_id):
    """ The verified owner of a private project, None for any other project """
    rpc = module.context.rpc_manager.timeout(5)
    if rpc.projects_get_project_kind(project_id) != "personal":
        return None
    # Ownership must not depend on membership, which the callers are about to change
    owner_id = rpc.projects_get_private_project_owner(project_id, require_member=False)
    return int(owner_id) if owner_id is not None else None
