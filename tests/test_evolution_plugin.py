"""Tests for strix.evolution.evolution_plugin (Group 5)."""

from __future__ import annotations

import ast
import shlex

import pytest

from strix.evolution.evolution_plugin import _TECHNIQUE_WEIGHTS, EvolutionPlugin
from strix.plugins.registry import PluginRegistry


def _assert_valid_python(cmd: str) -> str:
    assert cmd.startswith("python3 -c ")
    script = shlex.split(cmd)[2]
    ast.parse(script)
    return script


def test_register_tools_exposes_evolve_payload() -> None:
    plugin = EvolutionPlugin()
    names = {t.name for t in plugin.register_tools()}
    assert names == {"evolve_payload"}


def test_dockerfile_and_skills_nonempty() -> None:
    plugin = EvolutionPlugin()
    assert "pip install" in plugin.dockerfile_snippet()
    assert len(plugin.skills_prompt()) > 50


def test_build_command_unknown_tool_raises() -> None:
    plugin = EvolutionPlugin()
    with pytest.raises(NotImplementedError):
        plugin.build_command("nonexistent", {})


def test_build_command_produces_valid_python() -> None:
    plugin = EvolutionPlugin()
    cmd = plugin.build_command(
        "evolve_payload",
        {"target_url": "http://x/search", "base_payload": "' OR 1=1--", "generations": 3},
    )
    script = _assert_valid_python(cmd)
    assert "http://x/search" in script
    assert "PayloadGeneticAlgorithm" in script
    assert "combined_fitness" in script


def test_build_command_embeds_default_generations_and_population() -> None:
    plugin = EvolutionPlugin()
    cmd = plugin.build_command(
        "evolve_payload", {"target_url": "http://x", "base_payload": "x"}
    )
    script = _assert_valid_python(cmd)
    assert "max_generations=50" in script
    assert "population_size=20" in script


def test_build_command_respects_custom_generations_and_population() -> None:
    plugin = EvolutionPlugin()
    cmd = plugin.build_command(
        "evolve_payload",
        {
            "target_url": "http://x", "base_payload": "x",
            "generations": 7, "population_size": 12,
        },
    )
    script = _assert_valid_python(cmd)
    assert "max_generations=7" in script
    assert "population_size=12" in script


@pytest.mark.parametrize("technique", list(_TECHNIQUE_WEIGHTS.keys()))
def test_build_command_all_techniques_produce_valid_scripts(technique: str) -> None:
    plugin = EvolutionPlugin()
    cmd = plugin.build_command(
        "evolve_payload",
        {"target_url": "http://x", "base_payload": "x", "technique": technique},
    )
    script = _assert_valid_python(cmd)
    weights = _TECHNIQUE_WEIGHTS[technique]
    assert repr(weights) in script


def test_build_command_get_method_uses_params_not_json_body() -> None:
    plugin = EvolutionPlugin()
    cmd = plugin.build_command(
        "evolve_payload",
        {"target_url": "http://x", "base_payload": "x", "method": "GET"},
    )
    script = _assert_valid_python(cmd)
    assert "params=body" in script


def test_build_command_post_method_uses_json_body() -> None:
    plugin = EvolutionPlugin()
    cmd = plugin.build_command(
        "evolve_payload",
        {"target_url": "http://x", "base_payload": "x", "method": "POST"},
    )
    script = _assert_valid_python(cmd)
    assert "json=body" in script


def test_technique_weights_all_sum_reasonably() -> None:
    for weights in _TECHNIQUE_WEIGHTS.values():
        assert set(weights.keys()) == {
            "response_time", "error_message", "content_length", "status_code",
        }
        assert sum(weights.values()) == pytest.approx(1.0, abs=0.01)


# --- registry integration -----------------------------------------------------


def test_registry_discovers_evolution_plugin_via_web_category_shim() -> None:
    PluginRegistry.discover()
    plugin = PluginRegistry.get("evolution")
    assert plugin is not None
    assert plugin.category == "web"


def test_registry_get_tools_includes_evolve_payload() -> None:
    PluginRegistry.discover()
    tools = PluginRegistry.get_tools(["evolution"])
    assert any(t.name == "evolve_payload" for t in tools)


def test_registry_by_category_web_includes_evolution() -> None:
    PluginRegistry.discover()
    web_plugins = PluginRegistry.by_category("web")
    assert "evolution" in web_plugins
