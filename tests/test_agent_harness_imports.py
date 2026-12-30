from __future__ import annotations

import os
from pathlib import Path
import subprocess
import sys


def test_package_import_is_lazy_and_public_exports_resolve():
    root = Path(__file__).resolve().parents[1]
    env = os.environ.copy()
    env["PYTHONPATH"] = os.pathsep.join(
        item for item in (str(root / "src"), env.get("PYTHONPATH", "")) if item
    )
    script = """
import sys
import aios_harness

assert "aios_harness.model_gateway" not in sys.modules
assert "aios_harness.approval" not in sys.modules
assert "aios_harness.tool_runtime" not in sys.modules

from aios_harness import (
    ModelGateway,
    ApprovalService,
    ApprovalGatedToolRuntime,
    PreparedCallRecoveryCoordinator,
)

assert ModelGateway.__name__ == "ModelGateway"
assert ApprovalService.__name__ == "ApprovalService"
assert ApprovalGatedToolRuntime.__name__ == "ApprovalGatedToolRuntime"
assert PreparedCallRecoveryCoordinator.__name__ == "PreparedCallRecoveryCoordinator"
"""
    subprocess.run(
        [sys.executable, "-c", script],
        cwd=root,
        env=env,
        check=True,
        capture_output=True,
        text=True,
    )
