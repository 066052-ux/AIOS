from types import ModuleType
import sys

import pytest

from kee.mcp_server import (
    MAX_REQUEST_BYTES,
    MCPInputError,
    MCPResponseError,
    MAX_RESPONSE_BYTES,
    _check_size,
    _check_response_size,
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

    create_mcp_server(task_store=Store(), resolve_task_principal=lambda: "test-host",
                      authorize_task_read=lambda principal_id, task_id: True)
    assert "kee_get_task" in registered
    assert registered["kee_get_task"]("t-1") == {"task_id": "t-1", "state": "proposed"}

def _fake_mcp_modules(monkeypatch):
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
    return registered


def test_task_read_tool_is_not_registered_without_host_authorizer(monkeypatch):
    registered = _fake_mcp_modules(monkeypatch)

    class Store:
        def get_task(self, task_id):
            raise AssertionError("store must not be queried")

    create_mcp_server(task_store=Store())
    assert "kee_get_task" not in registered


def test_task_read_denial_happens_before_store_access(monkeypatch):
    registered = _fake_mcp_modules(monkeypatch)

    class Store:
        calls = 0
        def get_task(self, task_id):
            self.calls += 1
            return {"task_id": task_id}

    store = Store()
    create_mcp_server(task_store=store, resolve_task_principal=lambda: "test-host",
                      authorize_task_read=lambda principal_id, task_id: False)
    with pytest.raises(PermissionError, match="authorization denied"):
        registered["kee_get_task"]("t-1")
    assert store.calls == 0


def test_task_read_response_size_is_bounded(monkeypatch):
    registered = _fake_mcp_modules(monkeypatch)

    class Store:
        def get_task(self, task_id):
            return {"task_id": task_id, "payload": "x" * MAX_REQUEST_BYTES}

    create_mcp_server(task_store=Store(), resolve_task_principal=lambda: "test-host",
                      authorize_task_read=lambda principal_id, task_id: True)
    with pytest.raises(MCPResponseError, match="tool response exceeds"):
        registered["kee_get_task"]("t-1")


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
    assert result["execution_plans"]
    assert all(plan["execution_mode"] == "plan_only" for plan in result["execution_plans"])
    assert all(plan["status"] == "proposed" for plan in result["execution_plans"])
    assert all(plan["approval_required"] is True for plan in result["execution_plans"])

@pytest.fixture
def anyio_backend():
    return "asyncio"


@pytest.mark.anyio
async def test_real_mcp_client_lists_and_calls_tools():
    pytest.importorskip("mcp")
    from mcp import Client

    server = create_mcp_server()
    async with Client(server, raise_exceptions=True) as client:
        tools = await client.list_tools()
        names = {item.name for item in tools.tools}
        assert {"kee_run", "kee_search_knowledge", "kee_plan_tasks"} <= names

        result = await client.call_tool(
            "kee_search_knowledge",
            {"query": "compound interest", "limit": 3},
        )
        assert result.is_error is False
        assert result.structured_content is not None


def test_response_size_limit_rejects_without_echoing_payload():
    secret = "sensitive-provenance-" + "x" * MAX_RESPONSE_BYTES
    with pytest.raises(MCPResponseError, match="tool response exceeds") as error:
        _check_response_size({"provenance": secret})
    assert secret not in str(error.value)


def test_run_tool_rejects_oversized_response(monkeypatch):
    registered = _fake_mcp_modules(monkeypatch)
    import kee.mcp_server as module

    monkeypatch.setattr(module, "execute_request", lambda *args, **kwargs: {"result": "x" * MAX_RESPONSE_BYTES})
    create_mcp_server()
    with pytest.raises(MCPResponseError, match="tool response exceeds"):
        registered["kee_run"]("bounded query")


def test_search_tool_rejects_oversized_response(monkeypatch):
    from dataclasses import dataclass

    registered = _fake_mcp_modules(monkeypatch)

    @dataclass
    class Report:
        provenance: str

    class Catalog:
        def search_report(self, *args, **kwargs):
            return Report("x" * MAX_RESPONSE_BYTES)

    create_mcp_server(registry=Catalog())
    with pytest.raises(MCPResponseError, match="tool response exceeds"):
        registered["kee_search_knowledge"]("bounded query")


def test_plan_tool_rejects_oversized_response(monkeypatch):
    registered = _fake_mcp_modules(monkeypatch)
    import kee.mcp_server as module

    monkeypatch.setattr(
        module,
        "run_knowledge_evolution_workflow",
        lambda *args, **kwargs: {"execution_plans": ["x" * MAX_RESPONSE_BYTES]},
    )
    create_mcp_server()
    with pytest.raises(MCPResponseError, match="tool response exceeds"):
        registered["kee_plan_tasks"]("bounded query", records=[])



@pytest.mark.parametrize("principal", [None, "", "   ", 7, True, "p" * 257])
def test_task_read_rejects_missing_or_malformed_principal_before_store_access(monkeypatch, principal):
    registered = _fake_mcp_modules(monkeypatch)

    class Store:
        calls = 0

        def get_task(self, task_id):
            self.calls += 1
            raise AssertionError("store must not be queried")

    store = Store()
    create_mcp_server(
        task_store=store,
        resolve_task_principal=lambda: principal,
        authorize_task_read=lambda principal_id, task_id: True,
    )
    with pytest.raises(PermissionError, match="authorization denied"):
        registered["kee_get_task"]("task-1")
    assert store.calls == 0


@pytest.mark.parametrize("decision", [False, None, 1, "true", [], {}])
def test_task_read_requires_literal_true_authorization(monkeypatch, decision):
    registered = _fake_mcp_modules(monkeypatch)

    class Store:
        calls = 0

        def get_task(self, task_id):
            self.calls += 1
            raise AssertionError("store must not be queried")

    store = Store()
    create_mcp_server(
        task_store=store,
        resolve_task_principal=lambda: "principal-a",
        authorize_task_read=lambda principal_id, task_id: decision,
    )
    with pytest.raises(PermissionError, match="authorization denied"):
        registered["kee_get_task"]("task-1")
    assert store.calls == 0


@pytest.mark.parametrize("failure_at", ["resolver", "authorizer"])
def test_task_read_callback_exceptions_fail_closed_without_leaking_details(monkeypatch, failure_at):
    registered = _fake_mcp_modules(monkeypatch)

    class Store:
        calls = 0

        def get_task(self, task_id):
            self.calls += 1
            raise AssertionError("store must not be queried")

    store = Store()

    def resolver():
        if failure_at == "resolver":
            raise RuntimeError("private resolver detail")
        return "principal-a"

    def authorizer(principal_id, task_id):
        if failure_at == "authorizer":
            raise RuntimeError("private policy detail")
        return True

    create_mcp_server(
        task_store=store,
        resolve_task_principal=resolver,
        authorize_task_read=authorizer,
    )
    with pytest.raises(PermissionError, match="authorization denied") as error:
        registered["kee_get_task"]("task-1")
    assert "private" not in str(error.value)
    assert store.calls == 0


@pytest.mark.anyio
async def test_task_read_principal_context_isolated_across_concurrent_calls(monkeypatch):
    import asyncio
    from contextvars import ContextVar

    registered = _fake_mcp_modules(monkeypatch)
    active_principal = ContextVar("active_principal", default=None)

    class Store:
        def __init__(self):
            self.owners = {"task-a": "principal-a", "task-b": "principal-b"}

        def get_task(self, task_id):
            return {"task_id": task_id, "owner": self.owners[task_id]}

    store = Store()

    def authorize(principal_id, task_id):
        return store.owners.get(task_id) == principal_id

    create_mcp_server(
        task_store=store,
        resolve_task_principal=active_principal.get,
        authorize_task_read=authorize,
    )

    async def read_as(principal_id, task_id):
        token = active_principal.set(principal_id)
        try:
            return await asyncio.to_thread(registered["kee_get_task"], task_id)
        finally:
            active_principal.reset(token)

    results = await asyncio.gather(
        read_as("principal-a", "task-a"),
        read_as("principal-b", "task-b"),
    )
    assert results == [
        {"task_id": "task-a", "owner": "principal-a"},
        {"task_id": "task-b", "owner": "principal-b"},
    ]

    token = active_principal.set("principal-a")
    try:
        with pytest.raises(PermissionError, match="authorization denied"):
            await asyncio.to_thread(registered["kee_get_task"], "task-b")
    finally:
        active_principal.reset(token)
