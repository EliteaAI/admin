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

""" RPC — lifecycle audit maintenance """

from pylon.core.tools import web  # pylint: disable=E0611,E0401


class RPC:  # pylint: disable=E1101
    """ RPC Resource """

    @web.rpc("admin_lifecycle_audit_ensure_partitions")
    def lifecycle_audit_ensure_partitions_rpc(self, **kwargs):
        """ Daily schedule """
        _ = kwargs
        return self.lifecycle_audit_ensure_partitions()

    @web.rpc("admin_lifecycle_audit_apply_retention")
    def lifecycle_audit_apply_retention_rpc(self, **kwargs):
        """ Monthly schedule """
        _ = kwargs
        return self.lifecycle_audit_apply_retention()

    @web.rpc("admin_lifecycle_audit_drain")
    def lifecycle_audit_drain_rpc(self, **kwargs):
        """ One drain pass on demand """
        _ = kwargs
        return self.lifecycle_audit_drain()
