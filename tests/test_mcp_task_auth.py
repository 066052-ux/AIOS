from concurrent.futures import ThreadPoolExecutor
from contextvars import ContextVar, copy_context
from types import ModuleType
import sys

import pytest

from kee.mcp_server import create_mcp_server


def _registered_tools(monkeypatch):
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


class Store:
    def __init__(self):
        self.calls = []

    def get_task(self, task_id):
        self.calls.append(task_id)
        return {"task_id": task_id, "state": "proposed"}


def test_task_read_requires_resolver_and_authorizer(monkeypatch):
    registered = _registered_tools(monkeypatch)
    store = Store()

    create_mcp_server(
        task_store=store,
        resolve_task_principal=lambda: "alice",
    )
    assert "kee_get_task" not in registered
    assert store.calls == []


def test_missing_principal_fails_closed_before_store_read(monkeypatch):
    registered = _registered_tools(monkeypatch)
    store = Store()

    create_mcp_server(
        task_store=store,
        resolve_task_principal=lambda: None,
        authorize_task_read=lambda principal, task_id: True,
    )
    with pytest.raises(PermissionError, match="authorization denied"):
        registered["kee_get_task"]("task-1")
    assert store.calls == []


@pytest.mark.parametrize("principal", ["", "  ", object(), "x" * 257])
def test_malformed_principal_fails_closed(monkeypatch, principal):
    registered = _registered_tools(monkeypatch)
    store = Store()

    create_mcp_server(
        task_store=store,
        resolve_task_principal=lambda: principal,
        authorize_task_read=lambda principal_id, task_id: True,
    )
    with pytest.raises(PermissionError, match="authorization denied"):
        registered["kee_get_task"]("task-1")
    assert store.calls == []


def test_authorization_callback_exception_fails_closed(monkeypatch):
    registered = _registered_tools(monkeypatch)
    store = Store()

    def broken_policy(principal_id, task_id):
        raise RuntimeError("sensitive internal detail")

    create_mcp_server(
        task_store=store,
        resolve_task_principal=lambda: "alice",
        authorize_task_read=broken_policy,
    )
    with pytest.raises(PermissionError, match="authorization denied") as error:
        registered["kee_get_task"]("task-1")
    assert "sensitive internal detail" not in str(error.value)
    assert store.calls == []


@pytest.mark.parametrize("authorization_result", [False, None, 1, "true"])
def test_malformed_authorization_result_fails_closed(monkeypatch, authorization_result):
    registered = _registered_tools(monkeypatch)
    store = Store()

    create_mcp_server(
        task_store=store,
        resolve_task_principal=lambda: "alice",
        authorize_task_read=lambda principal_id, task_id: authorization_result,
    )
    with pytest.raises(PermissionError, match="authorization denied"):
        registered["kee_get_task"]("task-1")
    assert store.calls == []


def test_principal_resolver_exception_fails_closed(monkeypatch):
    registered = _registered_tools(monkeypatch)
    store = Store()

    def broken_resolver():
        raise RuntimeError("sensitive identity provider detail")

    create_mcp_server(
        task_store=store,
        resolve_task_principal=broken_resolver,
        authorize_task_read=lambda principal_id, task_id: True,
    )
    with pytest.raises(PermissionError, match="authorization denied") as error:
        registered["kee_get_task"]("task-1")
    assert "sensitive identity provider detail" not in str(error.value)
    assert store.calls == []


def test_cross_principal_task_read_is_denied(monkeypatch):
    registered = _registered_tools(monkeypatch)
    store = Store()
    ownership = {"task-alice": "alice"}

    create_mcp_server(
        task_store=store,
        resolve_task_principal=lambda: "bob",
        authorize_task_read=lambda principal_id, task_id: ownership.get(task_id) == principal_id,
    )
    with pytest.raises(PermissionError, match="authorization denied"):
        registered["kee_get_task"]("task-alice")
    assert store.calls == []


def test_concurrent_requests_keep_principals_isolated(monkeypatch):
    registered = _registered_tools(monkeypatch)
    store = Store()
    current_principal = ContextVar("current_principal", default=None)
    ownership = {"task-alice": "alice", "task-bob": "bob"}

    create_mcp_server(
        task_store=store,
        resolve_task_principal=lambda: current_principal.get(),
        authorize_task_read=lambda principal_id, task_id: ownership.get(task_id) == principal_id,
    )
    tool = registered["kee_get_task"]

    def invoke(principal, task_id):
        context = copy_context()
        context.run(current_principal.set, principal)
        return context.run(tool, task_id)

    with ThreadPoolExecutor(max_workers=2) as pool:
        alice = pool.submit(invoke, "alice", "task-alice")
        bob = pool.submit(invoke, "bob", "task-bob")
        assert alice.result()["task_id"] == "task-alice"
        assert bob.result()["task_id"] == "task-bob"

    assert sorted(store.calls) == ["task-alice", "task-bob"]


def test_not_found_result_is_bounded_and_uses_clean_task_id(monkeypatch):
    registered = _registered_tools(monkeypatch)

    class EmptyStore:
        def get_task(self, task_id):
            assert task_id == "missing"
            return None

    create_mcp_server(
        task_store=EmptyStore(),
        resolve_task_principal=lambda: "alice",
        authorize_task_read=lambda principal_id, task_id: principal_id == "alice",
    )
    assert registered["kee_get_task"](" missing ") == {
        "status": "not_found",
        "task_id": "missing",
    }
