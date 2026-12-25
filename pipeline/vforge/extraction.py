"""The structured output a model returns for one CVE.

These Pydantic models are sent to the API as the output schema. Three things
shape them:

- The fact names and kv formats are enumerations read from
  schema/facts.schema.json, so the response schema itself is limited to the
  catalogue. The product fact is left out, because it only carries a version.
- No field is a dictionary. Structured outputs cannot express free-form keys,
  so maps (kv files, sshd settings, units) are lists of named items here and
  are turned into the facts shape when a detection is assembled.
- Every field is required. Optional values are spelled as null, which gives
  every possible answer a place in the schema.
"""

from __future__ import annotations

from functools import lru_cache
from typing import Any, Literal, Optional

from pydantic import BaseModel, ConfigDict, create_model

from .catalogue import Catalogue, draft_facts

VERDICTS = ("exposed", "affected_not_exposed", "affected_exposure_unknown")


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class EvidenceQuote(_Strict):
    quote: str
    url: str


class ConditionDraft(_Strict):
    expr: str
    description: str
    origin: Literal["quoted", "model"]
    evidence: list[EvidenceQuote]


class MitigationDraft(_Strict):
    id: str
    expr: str
    description: str
    origin: Literal["quoted", "model"]
    evidence: list[EvidenceQuote]


class UnitState(_Strict):
    name: str
    enabled: Optional[bool]
    active: Optional[bool]


class ListenerState(_Strict):
    proto: Literal["tcp", "udp"]
    address: str
    port: int
    process: Optional[str]


class KeyValue(_Strict):
    key: str
    value: str


class KVEntry(_Strict):
    key: str
    tokens: list[str]


class KVFile(_Strict):
    path: str
    entries: list[KVEntry]


class FileState(_Strict):
    path: str
    exists: bool
    mode: Optional[str]
    size: Optional[int]


class ProcState(_Strict):
    name: str
    running: bool


class NginxDirectiveState(_Strict):
    name: str
    args: list[str]
    context: str


class NginxState(_Strict):
    modules: list[str]
    directives: list[NginxDirectiveState]


class ScenarioFacts(_Strict):
    """Facts of one scenario. null means the fact is not supplied; an empty list means collected and empty."""

    unit: list[UnitState]
    listeners: Optional[list[ListenerState]]
    sshd: Optional[list[KeyValue]]
    nginx: Optional[NginxState]
    kv: list[KVFile]
    file: list[FileState]
    sysctl: list[KeyValue]
    proc: list[ProcState]


class Scenario(_Strict):
    name: str
    expect: Literal["exposed", "affected_not_exposed", "affected_exposure_unknown"]
    facts: ScenarioFacts
    unknown: list[str]


@lru_cache(maxsize=4)
def output_model(catalogue: Catalogue) -> type[BaseModel]:
    """The top-level output model, with the fact enumeration taken from the schema file."""
    fact_name = Literal[draft_facts(catalogue)]  # type: ignore[valid-type]
    kv_format = Literal[catalogue.kv_formats]  # type: ignore[valid-type]
    fact_request = create_model(
        "FactRequestDraft",
        __base__=_Strict,
        fact=(fact_name, ...),
        name=(Optional[str], ...),
        path=(Optional[str], ...),
        format=(Optional[kv_format], ...),
        key=(Optional[str], ...),
    )
    return create_model(
        "ExtractionOutput",
        __base__=_Strict,
        requires=(list[fact_request], ...),  # type: ignore[valid-type]
        exposure=(Optional[ConditionDraft], ...),
        mitigations=(list[MitigationDraft], ...),
        scenarios=(list[Scenario], ...),
        notes=(str, ...),
    )


def _without_titles(node: Any) -> Any:
    if isinstance(node, dict):
        return {key: _without_titles(value) for key, value in node.items() if not (key == "title" and isinstance(value, str))}
    if isinstance(node, list):
        return [_without_titles(value) for value in node]
    return node


def output_schema(catalogue: Catalogue) -> dict[str, Any]:
    """The JSON Schema of the output model, without the titles Pydantic adds.

    This is the schema that is hashed into the request key. The backend
    passes it through the SDK's transform_schema before sending.
    """
    return _without_titles(output_model(catalogue).model_json_schema())
