"""Knowledge Evolution Engine minimal runtime."""

__version__ = "0.16.0"

from .core import KEEEngine, KEERequest, KEEError, TaskType

__all__ = ["KEEEngine", "KEERequest", "KEEError", "TaskType"]
