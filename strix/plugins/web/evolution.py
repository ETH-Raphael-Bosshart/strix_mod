"""Registers EvolutionPlugin with the plugin registry.

The plugin itself lives in ``strix.evolution.evolution_plugin`` (it's the
GA-driven ``evolve_payload`` tool, not a wrapped CLI tool, so it belongs
with the rest of the evolution engine) — ``PluginRegistry.discover()``
only scans ``strix/plugins/<category>/``, so this re-export is what makes
it show up under ``--plugins evolution`` / ``--plugin-category web``
alongside dalfox/kiterunner/feroxbuster.
"""

from __future__ import annotations

from strix.evolution.evolution_plugin import EvolutionPlugin


__all__ = ["EvolutionPlugin"]
