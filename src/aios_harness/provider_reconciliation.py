"""Typed, read-only provider operation lookup contracts."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
import hashlib
import hmac
import json
import sqlite3
from math import isfinite
from threading import RLock
from typing import Protocol, runtime_checkable


class ProviderEvidenceTrust(str, Enum):
    """How strongly an observation is authenticated; adapter output starts unverified."""

    UNVERIFIED = "UNVERIFIED"
    ADAPTER_ATTESTED = "ADAPTER_ATTESTED"
    PROVIDER_SIGNED = "PROVIDER_SIGNED"
    PROVIDER_HMAC_AUTHENTICATED = "PROVIDER_HMAC_AUTHENTICATED"
    PROVIDER_ED25519_AUTHENTICATED = "PROVIDER_ED25519_AUTHENTICATED"
    EXTERNALLY_VERIFIED = "EXTERNALLY_VERIFIED"
