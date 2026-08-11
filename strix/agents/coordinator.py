"""Master agent: builds a delegation plan across specialist agents, collects
their findings via the AgentBus, and correlates cross-specialist findings
into candidate kill chains (the classic "WebAgent found a JWT -> CloudAgent
checks whether it's a valid AWS credential" pattern).

Specialist modules (``specialist_recon``, ``specialist_web``, ...) import
``SpecialistConfig`` from here to define themselves; this module never
imports them back, so there's no import cycle — the same one-directional
relationship ``strix.plugins.base.BasePlugin`` has with individual plugins.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from strix.agents.agent_bus import AgentBus, FindingMessage, InProcessAgentBus, StatusMessage
from strix.plugins.registry import PluginRegistry


if TYPE_CHECKING:
    from mcp.types import Tool

    from strix.knowledge.rag_engine import RAGEngine


@dataclass
class SpecialistConfig:
    """Static definition of one specialist agent: its tool set and prompt focus."""

    name: str
    plugin_names: list[str]
    system_prompt_focus: str

    def resolve_tools(self) -> list[Tool]:
        if not PluginRegistry.all():
            PluginRegistry.discover()
        return PluginRegistry.get_tools(self.plugin_names)

    def build_system_prompt(self, base_prompt: str) -> str:
        if not PluginRegistry.all():
            PluginRegistry.discover()
        skills = PluginRegistry.get_skills(self.plugin_names)
        parts = [
            base_prompt.strip(),
            f"## SPECIALIST FOCUS: {self.name.upper()}",
            self.system_prompt_focus.strip(),
        ]
        if skills:
            parts.append(f"## AVAILABLE PLUGIN SKILLS\n{skills}")
        return "\n\n".join(parts)


@dataclass
class ScanContext:
    """What the coordinator knows about the target before delegating."""

    target: str
    tech_stack: list[str] = field(default_factory=list)
    has_cloud_credentials: bool = False
    is_ai_app: bool = False


@dataclass
class DelegationPlan:
    specialists: list[str]
    rationale: dict[str, str]


@dataclass
class SpecialistResult:
    specialist: str
    findings: list[FindingMessage] = field(default_factory=list)
    status: str = "completed"


@dataclass
class KillChainCandidate:
    tag: str
    findings: list[FindingMessage]
    hypothesis: str


class Coordinator:
    """Plans delegation, collects specialist results, correlates findings."""

    def __init__(self, bus: AgentBus | None = None, rag_engine: RAGEngine | None = None) -> None:
        self.bus = bus or InProcessAgentBus()
        self._rag_engine = rag_engine
        self._results: dict[str, SpecialistResult] = {}

    def build_plan(self, context: ScanContext) -> DelegationPlan:
        """Recon and web always run; cloud/ai_redteam are conditional on what
        the target actually has (no point spinning up a cloud specialist
        against a target with no cloud credentials to test with)."""
        specialists = ["recon", "web"]
        rationale = {
            "recon": "always run recon first to map attack surface",
            "web": "target has a web-facing component",
        }
        if context.has_cloud_credentials:
            specialists.append("cloud")
            rationale["cloud"] = "cloud credentials were provided for this scan"
        if context.is_ai_app:
            specialists.append("ai_redteam")
            rationale["ai_redteam"] = "target is an LLM/AI-integrated application"
        return DelegationPlan(specialists=specialists, rationale=rationale)

    def rag_context(self, context: ScanContext, finding_type: str) -> str:
        """Historical-exploit context for the plan's tech stack, or "" if no
        RAGEngine was supplied (RAG injection is opt-in, see --enable-rag)."""
        if self._rag_engine is None or not context.tech_stack:
            return ""
        return self._rag_engine.get_context(
            tech_stack=context.tech_stack, finding_type=finding_type
        )

    async def record_result(self, result: SpecialistResult) -> None:
        self._results[result.specialist] = result
        for finding in result.findings:
            await self.bus.publish(finding)
        await self.bus.publish(StatusMessage(agent=result.specialist, status=result.status))

    def correlate_kill_chains(self) -> list[KillChainCandidate]:
        """Findings sharing a correlation_tag across >1 specialist are a
        candidate kill chain — e.g. a "jwt" tag from the web specialist and
        an "aws" tag from the cloud specialist both landing on "aws-token"
        means "check whether the leaked JWT IS the AWS token"."""
        by_tag: dict[str, list[FindingMessage]] = {}
        for result in self._results.values():
            for finding in result.findings:
                for tag in finding.correlation_tags:
                    by_tag.setdefault(tag, []).append(finding)

        chains = []
        for tag, findings in sorted(by_tag.items()):
            agents_involved = sorted({f.agent for f in findings})
            if len(agents_involved) > 1:
                chains.append(
                    KillChainCandidate(
                        tag=tag,
                        findings=findings,
                        hypothesis=(
                            f"Findings tagged {tag!r} span {', '.join(agents_involved)} — "
                            "investigate whether they chain into a single exploit path."
                        ),
                    )
                )
        return chains

    def summary(self) -> dict[str, Any]:
        return {
            "specialists_run": sorted(self._results.keys()),
            "total_findings": sum(len(r.findings) for r in self._results.values()),
            "kill_chain_candidates": len(self.correlate_kill_chains()),
        }
