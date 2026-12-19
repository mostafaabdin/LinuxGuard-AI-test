from typing import Any
from pydantic import BaseModel, Field


class ObserveResponse(BaseModel):
    should_call_ai: bool
    severity: str
    triggered_sources: list[str] = Field(default_factory=list)
    evidence: dict[str, Any] = Field(default_factory=dict)
    snapshot: dict[str, Any] = Field(default_factory=dict)


class AiAnalysisResponse(BaseModel):
    triggered: bool
    reason: str
    severity: str
    triggered_sources: list[str] = Field(default_factory=list)
    summary: str
    recommended_action: str
    model_name: str = ""
    mode: str = ""
    
    latency_ms: float | None = None


class ArchiveResponse(BaseModel):
    available: bool
    count: int = 0
    items: list[Any] = Field(default_factory=list)
    note: str = ""


class RunnerStatusResponse(BaseModel):
    available: bool
    module_path: str = ""
    functions: list[str] = Field(default_factory=list)
    status: dict[str, Any] = Field(default_factory=dict)
    note: str = ""
