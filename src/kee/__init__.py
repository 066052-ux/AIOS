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
from .retention_policy import RetentionPolicy, RetentionPolicyError, RetentionCutoffs
from .retention_maintenance import RetentionMaintenanceError, run_retention_maintenance
from .retention_audit import RetentionAuditError, SQLiteRetentionAuditStore, run_retention_maintenance_with_audit
from .retention_metrics import RetentionMetricsError, RetentionMetrics, run_retention_maintenance_with_metrics
from .retention_health import RetentionHealthError, check_retention_liveness, check_retention_readiness
from .retention_observability import run_retention_maintenance_with_observability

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
    "RetentionPolicy", "RetentionPolicyError", "RetentionCutoffs",
    "RetentionMaintenanceError", "run_retention_maintenance",
    "RetentionAuditError", "SQLiteRetentionAuditStore", "run_retention_maintenance_with_audit",
    "RetentionMetricsError", "RetentionMetrics", "run_retention_maintenance_with_metrics",
    "RetentionHealthError", "check_retention_liveness", "check_retention_readiness",
    "run_retention_maintenance_with_observability",
]
