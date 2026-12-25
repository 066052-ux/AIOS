"""Knowledge Evolution Engine minimal runtime."""

__version__ = "0.30.0"

from .core import KEEEngine, KEERequest, KEEError, TaskType
from .knowledge_contract import validate_record, normalize_record, record_fingerprint
from .knowledge_repository import KnowledgeRepository
from .canonical_retrieval import search_canonical_records

__all__ = [
    "KEEEngine", "KEERequest", "KEEError", "TaskType",
    "validate_record", "normalize_record", "record_fingerprint",
    "KnowledgeRepository", "search_canonical_records",
]
