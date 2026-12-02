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

import flask  # pylint: disable=E0401,W0611

from pylon.core.tools import log  # pylint: disable=E0611,E0401,W0611

from tools import auth  # pylint: disable=E0401
from tools import api_tools, register_openapi  # pylint: disable=E0401


TASK_NODE_PLUGINS = ["worker_client", "applications"]

USER_INPUT_PREVIEW_LIMIT = 100


def _parse_meta_fields(meta):
    """ Extract first-class fields from the caller-supplied meta dict. """
    if not isinstance(meta, dict):
        return None, None, None
    #
    project_id = meta.get("project_id")
    #
    user_context = meta.get("user_context")
    user_id = user_context.get("user_id") if isinstance(user_context, dict) else None
    #
    preview = meta.get("user_input_preview")
    if isinstance(preview, str):
        preview = preview[:USER_INPUT_PREVIEW_LIMIT]
    else:
        preview = None
    #
    return project_id, user_id, preview


def _request_dump(module_manager, task_id):
    """ Ask the pylon that owns this task for its stack. Read-only, never kills. """
    if "worker_client" not in module_manager.modules:
        return {"ok": False, "error": "worker_client plugin is not available"}
    #
    worker_client = module_manager.modules["worker_client"].module
    #
    log.info("admin.active_tasks: dumping stack of task %s", task_id)
    #
    try:
        return worker_client.request_task_dump(task_id)
    except Exception as exc:  # pylint: disable=W0703
        log.exception("admin.active_tasks: stack dump failed")
        return {"ok": False, "error": f"stack dump failed: {exc}"}


def _request_memory(module_manager):
    """ Memory per indexer task plus per-pylon totals. Read-only, warn-only. """
    if "worker_client" not in module_manager.modules:
        return {"ok": False, "error": "worker_client plugin is not available", "nodes": [], "tasks": {}}
    #
    worker_client = module_manager.modules["worker_client"].module
    #
    try:
        replies = worker_client.request_task_memory()
    except Exception as exc:  # pylint: disable=W0703
        log.exception("admin.active_tasks: memory request failed")
        return {"ok": False, "error": f"memory request failed: {exc}", "nodes": [], "tasks": {}}
    #
    result = _merge_memory_replies(replies)
    result["local_runner_idents"] = _local_runner_idents(module_manager)
    return result


def _local_runner_idents(module_manager):
    """ Idents of pylon_main's own TaskNodes: their tasks are threads, no per-task memory """
    idents = []
    for plugin_name in ("elitea_core", "worker_client", "admin"):
        if plugin_name not in module_manager.modules:
            continue
        task_node = getattr(module_manager.modules[plugin_name].module, "task_node", None)
        ident = getattr(task_node, "ident", None)
        if ident:
            idents.append(ident)
    return idents


def _merge_memory_replies(replies):
    """ Flatten indexer replies into {nodes, tasks} for the UI """
    nodes = []
    tasks = {}
    #
    for reply in replies or []:
        nodes.append({
            "pylon_id": reply.get("pylon_id"),
            "runner_idents": reply.get("runner_idents") or [],
            "used_bytes": reply.get("used_bytes"),
            "used_net_bytes": reply.get("used_net_bytes"),
            "limit_bytes": reply.get("limit_bytes"),
            "limit_source": reply.get("limit_source"),
            "pressure_avg10": reply.get("pressure_avg10"),
            "warn_mb": reply.get("warn_mb"),
            "runtime_warn_min": reply.get("runtime_warn_min"),
            "task_count": len(reply.get("tasks") or {}),
            "age_seconds": reply.get("age_seconds"),
            "interval": reply.get("interval"),
            "collect_seconds": reply.get("collect_seconds"),
            "host": reply.get("host"),
            "error": reply.get("error"),
        })
        for task_id, item in (reply.get("tasks") or {}).items():
            tasks[task_id] = dict(
                item, pylon_id=reply.get("pylon_id"), warn_mb=reply.get("warn_mb"),
                runtime_warn_min=reply.get("runtime_warn_min"),
                age_seconds=reply.get("age_seconds"),
            )
    #
    return {"ok": True, "nodes": nodes, "tasks": tasks}


def _started_at(task_node, task_id):
    """ Last-known state timestamp for a task, as ISO string (start-time proxy). """
    event_data = task_node.state_events.get(task_id)
    if event_data and "timestamp" in event_data:
        ts = event_data["timestamp"]
        if isinstance(ts, datetime.datetime):
            return ts.isoformat()
    return None


class AdminAPI(api_tools.APIModeHandler):  # pylint: disable=R0903
    """ API """

    def _discover_task_nodes(self):
        """ Find all plugins that have a task_node attribute """
        module_manager = self.module.context.module_manager
        nodes = []
        #
        for plugin_name in TASK_NODE_PLUGINS:
            if plugin_name in module_manager.modules:
                plugin = module_manager.modules[plugin_name].module
                if hasattr(plugin, "task_node") and \
                        getattr(plugin, "task_node", None) is not None:
                    nodes.append({
                        "plugin": plugin_name,
                        "node": f"{plugin_name}.task_node",
                    })
        #
        return nodes

    def _get_task_node(self, node_str):
        """ Resolve a node string like 'worker_client.task_node' to the actual object """
        module_manager = self.module.context.module_manager
        #
        plugin_name, task_node_name = node_str.split(".", 1)
        #
        if plugin_name not in module_manager.modules:
            return None
        #
        plugin = module_manager.modules[plugin_name].module
        return getattr(plugin, task_node_name, None)

    def _collect_node_data(self, node_info):
        """ Collect pool and task state for a single node """
        task_node = self._get_task_node(node_info["node"])
        if task_node is None:
            return {
                "plugin": node_info["plugin"],
                "node": node_info["node"],
                "pools": [],
                "tasks": [],
            }
        #
        pools = []
        tasks = []
        #
        with task_node.lock:
            for state in task_node.global_pool_state.values():
                for node in state.values():
                    pools.append({
                        "pool": node.get("pool", None),
                        "ident": node.get("ident", None),
                        "task_limit": node.get("task_limit", None),
                        "running_tasks": node.get("running_tasks", None),
                    })
            #
            for state in task_node.global_task_state.values():
                status = state.get("status", None)
                if status == "stopped":
                    continue
                #
                task_id = state.get("task_id", None)
                meta = state.get("meta", None)
                #
                project_id, user_id, user_input_preview = _parse_meta_fields(meta)
                #
                if meta is not None:
                    meta = str(meta)
                #
                started_at = _started_at(task_node, task_id)
                #
                tasks.append({
                    "task_id": task_id,
                    "requestor": state.get("requestor", None),
                    "runner": state.get("runner", None),
                    "status": status,
                    "meta": meta,
                    "node": node_info["node"],
                    "project_id": project_id,
                    "user_id": user_id,
                    "user_input_preview": user_input_preview,
                    "started_at": started_at,
                })
        #
        return {
            "plugin": node_info["plugin"],
            "node": node_info["node"],
            "pools": pools,
            "tasks": tasks,
        }

    @register_openapi(
        name="Get Active Task Nodes",
        description="List active task nodes and their pool/task state. "
                    "Supports action=list|refresh|stop|dump|memory.",
        parameters=[
            {"name": "action", "in": "query", "schema": {"type": "string", "default": "list"}},
            {"name": "node", "in": "query", "schema": {"type": "string"}},
            {"name": "scope", "in": "query", "schema": {"type": "string"}}
        ]
    )
    @auth.decorators.check_api(["runtime.plugins"])
    def get(self):  # pylint: disable=R0911,R0912
        """ Process GET """
        action = flask.request.args.get("action", "list")
        node = flask.request.args.get("node", None)
        scope = flask.request.args.get("scope", None)
        #
        # list
        #
        if action == "list":
            discovered = self._discover_task_nodes()
            nodes = []
            for node_info in discovered:
                nodes.append(self._collect_node_data(node_info))
            return {"nodes": nodes}
        #
        # refresh
        #
        if action == "refresh":
            if node is None or scope is None:
                return {"ok": False, "error": "node or scope not set"}
            #
            task_node = self._get_task_node(node)
            if task_node is None:
                return {"ok": False, "error": "unknown node"}
            #
            if scope == "pool":
                task_node.query_pool_state()
            elif scope == "task":
                task_node.query_task_state()
            else:
                return {"ok": False, "error": "unknown scope"}
            #
            return {"ok": True}
        #
        # stop
        #
        if action == "stop":
            if node is None or scope is None:
                return {"ok": False, "error": "node or scope not set"}
            #
            task_node = self._get_task_node(node)
            if task_node is None:
                return {"ok": False, "error": "unknown node"}
            #
            log.info(
                "admin.active_tasks: stopping task %s on node %s",
                scope, node,
            )
            try:
                task_node.stop_task(scope)
            except Exception as exc:  # pylint: disable=W0703
                log.exception("admin.active_tasks: stop_task failed")
                return {"ok": False, "error": f"stop_task failed: {exc}"}
            #
            return {"ok": True, "task_id": scope}
        #
        # dump
        #
        if action == "dump":
            if scope is None:
                return {"ok": False, "error": "scope (task_id) not set"}
            #
            return _request_dump(self.module.context.module_manager, scope)
        #
        # memory
        #
        if action == "memory":
            return _request_memory(self.module.context.module_manager)
        #
        return {"ok": False, "error": "unknown action"}


class API(api_tools.APIBase):  # pylint: disable=R0903
    """ API """

    url_params = [
        "<string:mode>",
    ]

    mode_handlers = {
        'administration': AdminAPI,
    }
