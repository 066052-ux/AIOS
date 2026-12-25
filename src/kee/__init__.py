"""Knowledge Evolution Engine minimal runtime."""

__version__ = "0.40.0"

from .core import KEEEngine, KEERequest, KEEError, TaskType
from .knowledge_contract import validate_record, normalize_record, record_fingerprint
from .knowledge_repository import KnowledgeRepository
from .canonical_retrieval import search_canonical_records
from .canonical_graph import build_canonical_knowledge_graph
from .discovery_engine import discover_knowledge
from .canonical_evaluation import evaluate_canonical_retrieval
from .discovery_evaluation import evaluate_discovery_run
from .task_planner import plan_next_tasks
from .task_executor import execute_approved_tasks, task_fingerprint
from .workflow import run_knowledge_evolution_workflow
from .task_lifecycle import TaskLifecycleStore
from .feedback import validate_task_outcome, record_task_feedback
from .scheduler import KnowledgeEvolutionScheduler
from .api import API_VERSION, KEEAPIError, execute_request
from .agent_runtime import (AgentRuntime, Capability, RuntimeDenied, SQLiteRuntimeAuditStore, TaskLifecycleApprovalStore, ToolDefinition, ToolRegistry)

__all__ = [
    "KEEEngine", "KEERequest", "KEEError", "TaskType",
    "validate_record", "normalize_record", "record_fingerprint",
    "KnowledgeRepository", "search_canonical_records",
    "build_canonical_knowledge_graph", "discover_knowledge",
    "evaluate_canonical_retrieval", "evaluate_discovery_run", "plan_next_tasks",
    "execute_approved_tasks", "task_fingerprint",
    "run_knowledge_evolution_workflow", "TaskLifecycleStore",
    "validate_task_outcome", "record_task_feedback",
    "KnowledgeEvolutionScheduler",
    "API_VERSION", "KEEAPIError", "execute_request",
    "AgentRuntime", "Capability", "RuntimeDenied", "SQLiteRuntimeAuditStore", "TaskLifecycleApprovalStore",
    "ToolDefinition", "ToolRegistry",
]
