"""Knowledge Evolution Engine minimal runtime."""

__version__ = "0.34.0"

from .core import KEEEngine, KEERequest, KEEError, TaskType
from .knowledge_contract import validate_record, normalize_record, record_fingerprint
from .knowledge_repository import KnowledgeRepository
from .canonical_retrieval import search_canonical_records
from .canonical_graph import build_canonical_knowledge_graph
from .discovery_engine import discover_knowledge
from .canonical_evaluation import evaluate_canonical_retrieval
from .discovery_evaluation import evaluate_discovery_run

__all__ = [
    "KEEEngine", "KEERequest", "KEEError", "TaskType",
    "validate_record", "normalize_record", "record_fingerprint",
    "KnowledgeRepository", "search_canonical_records",
    "build_canonical_knowledge_graph", "discover_knowledge",
    "evaluate_canonical_retrieval", "evaluate_discovery_run",
]
