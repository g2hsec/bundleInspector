"""Shared base for every privileged-MCP contract DTO.

All wire, capability, and (later) crypto DTOs subclass :class:`ContractModel` so they are uniformly
closed (``extra="forbid"``) and immutable (``frozen=True``), as required by ``VAL-030``.
"""

from __future__ import annotations

from typing import Annotated

from pydantic import BaseModel, ConfigDict, Field

__all__ = [
    "ContractModel",
    "MAX_IJSON_INTEGER",
    "StrictIJSONNonNegativeInt",
    "StrictNonNegativeInt",
]

# A non-negative, exact integer that rejects ``bool`` and ``float`` (doc 09 sec. 7.4 / MCP-AI-032).
StrictNonNegativeInt = Annotated[int, Field(strict=True, ge=0)]
MAX_IJSON_INTEGER = (1 << 53) - 1
StrictIJSONNonNegativeInt = Annotated[
    int,
    Field(strict=True, ge=0, le=MAX_IJSON_INTEGER),
]


class ContractModel(BaseModel):
    """Closed, immutable base config for every contract DTO."""

    model_config = ConfigDict(extra="forbid", frozen=True)
