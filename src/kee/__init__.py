"""Knowledge Evolution Engine minimal runtime."""

__version__ = "0.14.0"

from .core import KEEEngine, KEERequest, KEEError, TaskType

__all__ = ["KEEEngine", "KEERequest", "KEEError", "TaskType"]
