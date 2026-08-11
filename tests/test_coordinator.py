"""Tests for strix.agents.coordinator + specialist_* modules (Group 3)."""

from __future__ import annotations

from strix.agents.agent_bus import FindingMessage, InProcessAgentBus
from strix.agents.coordinator import (
    Coordinator,
    DelegationPlan,
    ScanContext,
    SpecialistConfig,
    SpecialistResult,
)
from strix.agents.specialist_ai_redteam import SPECIALIST as AI_REDTEAM_SPECIALIST
from strix.agents.specialist_cloud import SPECIALIST as CLOUD_SPECIALIST
from strix.agents.specialist_recon import SPECIALIST as RECON_SPECIALIST
from strix.agents.specialist_web import SPECIALIST as WEB_SPECIALIST


def _finding(agent: str, tags: list[str] | None = None, title: str = "finding") -> FindingMessage:
    return FindingMessage(
        agent=agent, title=title, category="misc", severity="high",
        target="https://example.com", detail="detail", correlation_tags=tags or [],
    )


# --- specialist configs ------------------------------------------------------


def test_recon_specialist_always_uses_recon_plugins() -> None:
    assert RECON_SPECIALIST.name == "recon"
    assert set(RECON_SPECIALIST.plugin_names) == {"amass", "shodan", "theharvester"}


def test_web_specialist_plugin_set() -> None:
    assert WEB_SPECIALIST.name == "web"
    assert set(WEB_SPECIALIST.plugin_names) == {"dalfox", "kiterunner", "feroxbuster"}


def test_cloud_specialist_plugin_set() -> None:
    assert CLOUD_SPECIALIST.name == "cloud"
    assert set(CLOUD_SPECIALIST.plugin_names) == {"prowler", "kubehunter"}


def test_ai_redteam_specialist_plugin_set() -> None:
    assert AI_REDTEAM_SPECIALIST.name == "ai_redteam"
    assert set(AI_REDTEAM_SPECIALIST.plugin_names) == {
        "prompt_injection", "rag_poisoning", "mcp_exploit", "agent_escape",
    }


def test_specialist_resolve_tools_returns_only_its_own_plugins() -> None:
    tools = WEB_SPECIALIST.resolve_tools()
    names = {t.name for t in tools}
    assert "test_direct_injection" not in names  # ai_redteam tool, not web's
    assert any("dalfox" in n or "xss" in n.lower() for n in names) or len(tools) > 0


def test_specialist_build_system_prompt_includes_focus_and_skills() -> None:
    prompt = AI_REDTEAM_SPECIALIST.build_system_prompt("BASE PROMPT")
    assert "BASE PROMPT" in prompt
    assert "SPECIALIST FOCUS: AI_REDTEAM" in prompt
    assert "AVAILABLE PLUGIN SKILLS" in prompt
    assert "prompt injection" in prompt.lower()


def test_specialist_config_is_a_plain_reusable_dataclass() -> None:
    custom = SpecialistConfig(name="custom", plugin_names=[], system_prompt_focus="focus")
    assert custom.build_system_prompt("base") == "base\n\n## SPECIALIST FOCUS: CUSTOM\n\nfocus"


# --- Coordinator.build_plan --------------------------------------------------


def test_build_plan_minimal_context_runs_recon_and_web_only() -> None:
    coordinator = Coordinator()
    plan = coordinator.build_plan(ScanContext(target="https://example.com"))
    assert plan.specialists == ["recon", "web"]
    assert "recon" in plan.rationale
    assert "web" in plan.rationale


def test_build_plan_includes_cloud_when_credentials_present() -> None:
    coordinator = Coordinator()
    plan = coordinator.build_plan(
        ScanContext(target="https://example.com", has_cloud_credentials=True)
    )
    assert "cloud" in plan.specialists


def test_build_plan_includes_ai_redteam_when_is_ai_app() -> None:
    coordinator = Coordinator()
    plan = coordinator.build_plan(ScanContext(target="https://example.com", is_ai_app=True))
    assert "ai_redteam" in plan.specialists


def test_build_plan_includes_all_four_when_fully_applicable() -> None:
    coordinator = Coordinator()
    plan = coordinator.build_plan(
        ScanContext(
            target="https://example.com", has_cloud_credentials=True, is_ai_app=True
        )
    )
    assert set(plan.specialists) == {"recon", "web", "cloud", "ai_redteam"}


def test_build_plan_returns_delegation_plan_instance() -> None:
    coordinator = Coordinator()
    plan = coordinator.build_plan(ScanContext(target="x"))
    assert isinstance(plan, DelegationPlan)


# --- Coordinator.rag_context --------------------------------------------------


def test_rag_context_empty_without_engine() -> None:
    coordinator = Coordinator(rag_engine=None)
    context = ScanContext(target="x", tech_stack=["php", "mysql"])
    assert coordinator.rag_context(context, "sql injection") == ""


def test_rag_context_empty_without_tech_stack() -> None:
    class _StubEngine:
        def get_context(self, **_kwargs: object) -> str:
            return "should not be called"

    coordinator = Coordinator(rag_engine=_StubEngine())  # type: ignore[arg-type]
    context = ScanContext(target="x", tech_stack=[])
    assert coordinator.rag_context(context, "sql injection") == ""


def test_rag_context_delegates_to_engine() -> None:
    captured = {}

    class _StubEngine:
        def get_context(self, tech_stack: list[str], finding_type: str) -> str:
            captured["tech_stack"] = tech_stack
            captured["finding_type"] = finding_type
            return "relevant exploit context"

    coordinator = Coordinator(rag_engine=_StubEngine())  # type: ignore[arg-type]
    context = ScanContext(target="x", tech_stack=["php"])
    result = coordinator.rag_context(context, "sql injection")

    assert result == "relevant exploit context"
    assert captured == {"tech_stack": ["php"], "finding_type": "sql injection"}


# --- Coordinator.record_result / correlate_kill_chains -----------------------


async def test_record_result_publishes_findings_and_status() -> None:
    bus = InProcessAgentBus()
    coordinator = Coordinator(bus=bus)
    findings_q = await bus.subscribe("findings")
    status_q = await bus.subscribe("status")

    await coordinator.record_result(
        SpecialistResult(specialist="web", findings=[_finding("web")], status="completed")
    )

    assert findings_q.qsize() == 1
    assert status_q.qsize() == 1


def test_correlate_kill_chains_empty_with_no_results() -> None:
    coordinator = Coordinator()
    assert coordinator.correlate_kill_chains() == []


async def test_correlate_kill_chains_finds_cross_specialist_tag_match() -> None:
    coordinator = Coordinator()
    await coordinator.record_result(
        SpecialistResult(
            specialist="web",
            findings=[_finding("web", tags=["jwt", "aws"], title="Leaked JWT")],
        )
    )
    await coordinator.record_result(
        SpecialistResult(
            specialist="cloud",
            findings=[_finding("cloud", tags=["aws"], title="Valid AWS STS token")],
        )
    )

    chains = coordinator.correlate_kill_chains()
    assert len(chains) == 1
    assert chains[0].tag == "aws"
    assert {f.agent for f in chains[0].findings} == {"web", "cloud"}
    assert "web" in chains[0].hypothesis and "cloud" in chains[0].hypothesis


async def test_correlate_kill_chains_ignores_single_specialist_tags() -> None:
    coordinator = Coordinator()
    await coordinator.record_result(
        SpecialistResult(
            specialist="web",
            findings=[_finding("web", tags=["xss"]), _finding("web", tags=["xss"])],
        )
    )
    assert coordinator.correlate_kill_chains() == []


async def test_summary_reports_specialists_findings_and_chains() -> None:
    coordinator = Coordinator()
    await coordinator.record_result(
        SpecialistResult(specialist="web", findings=[_finding("web", tags=["jwt"])])
    )
    await coordinator.record_result(
        SpecialistResult(specialist="cloud", findings=[_finding("cloud", tags=["jwt"])])
    )

    summary = coordinator.summary()
    assert summary["specialists_run"] == ["cloud", "web"]
    assert summary["total_findings"] == 2
    assert summary["kill_chain_candidates"] == 1
