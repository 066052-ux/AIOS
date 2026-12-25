from types import ModuleType
import sys

import pytest

from kee.mcp_server import (
    MAX_REQUEST_BYTES,
    MCPInputError,
    _check_size,
    _validate_domains,
    _validate_query,
    create_mcp_server,
)


def test_query_and_domain_validation():
    assert _validate_query("  formula search  ") == "formula search"
    assert _validate_domains([" finance "]) == ["finance"]
    with pytest.raises(MCPInputError):
        _validate_query(" ")
    with pytest.raises(MCPInputError):
        _validate_domains([""])


def test_request_size_limit():
    with pytest.raises(MCPInputError, match="exceeds"):
        _check_size({"payload": "x" * MAX_REQUEST_BYTES})


def test_create_server_registers_only_allowlisted_tools(monkeypatch):
    registered = {}

    class FakeServer:
        def __init__(self, name):
            self.name = name

        def tool(self):
            def register(fn):
                registered[fn.__name__] = fn
                return fn
            return register

    fake_mcp = ModuleType("mcp")
    fake_server = ModuleType("mcp.server")
    fake_server.MCPServer = FakeServer
    fake_mcp.server = fake_server
    monkeypatch.setitem(sys.modules, "mcp", fake_mcp)
    monkeypatch.setitem(sys.modules, "mcp.server", fake_server)

    server = create_mcp_server()
    assert server.name == "KEE Knowledge Evolution Engine"
    assert set(registered) == {"kee_run", "kee_search_knowledge", "kee_plan_tasks"}


def test_task_read_tool_requires_host_injected_store(monkeypatch):
    registered = {}

    class FakeServer:
        def __init__(self, name):
            self.name = name

        def tool(self):
            def register(fn):
                registered[fn.__name__] = fn
                return fn
            return register

    fake_mcp = ModuleType("mcp")
    fake_server = ModuleType("mcp.server")
    fake_server.MCPServer = FakeServer
    fake_mcp.server = fake_server
    monkeypatch.setitem(sys.modules, "mcp", fake_mcp)
    monkeypatch.setitem(sys.modules, "mcp.server", fake_server)

    class Store:
        def get_task(self, task_id):
            return {"task_id": task_id, "state": "proposed"}

    create_mcp_server(task_store=Store())
    assert "kee_get_task" in registered
    assert registered["kee_get_task"]("t-1") == {"task_id": "t-1", "state": "proposed"}

def test_plan_tool_returns_plan_only_without_execution(monkeypatch):
    registered = {}

    class FakeServer:
        def __init__(self, name):
            self.name = name

        def tool(self):
            def register(fn):
                registered[fn.__name__] = fn
                return fn
            return register

    fake_mcp = ModuleType("mcp")
    fake_server = ModuleType("mcp.server")
    fake_server.MCPServer = FakeServer
    fake_mcp.server = fake_server
    monkeypatch.setitem(sys.modules, "mcp", fake_mcp)
    monkeypatch.setitem(sys.modules, "mcp.server", fake_server)

    create_mcp_server()
    result = registered["kee_plan_tasks"](
        query="compound interest growth",
        records=[],
        max_tasks=5,
    )
    assert result["execution"]["status"] == "not_executed"
    assert result["execution"]["handler_invocations"] == 0
    assert result["execution_plans"] == []
