# Copyright 2026 Imran Hafeez (RZA)
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
"""Export lab-only lookup rows for Replicant's default synthetic entity model."""

from __future__ import annotations

import argparse
import csv
import sys

from replicant.entities.model import EntityModel
from replicant.validation.context import inventory

# Scope the lookup to one case. Never export the generator's adversary list,
# control labels, run identifiers or expected outcomes.
_ROLES = {
    "REP-006": ("benign_external", "known_destination"),
    "REP-024": ("approved_proxy", "approved_proxy"),
    "REP-028": ("mgmt_hosts", "management"),
    "REP-052": ("server_hosts", "distribution_server"),
    "REP-054": ("server_hosts", "backup_server"),
}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("technique", choices=sorted(_ROLES))
    tid = parser.parse_args().technique
    pool, role = _ROLES[tid]
    addresses = inventory(tid, EntityModel.build())[pool]
    writer = csv.writer(sys.stdout, lineterminator="\n")
    writer.writerow(["technique", "address", "role"])
    writer.writerows((tid, ip, role) for ip in addresses)


if __name__ == "__main__":
    main()
