"""Auto-discovers and loads plugins."""

from __future__ import annotations

import importlib
import pkgutil
from pathlib import Path
from typing import TYPE_CHECKING, ClassVar

from .base import BasePlugin


if TYPE_CHECKING:
    from mcp.types import Tool


_CATEGORIES = ["recon", "web", "cloud", "exploit", "ad", "traffic", "ai_redteam"]


class PluginRegistry:
    _plugins: ClassVar[dict[str, BasePlugin]] = {}
    _tool_owner: ClassVar[dict[str, str]] = {}  # tool name -> plugin name

    @classmethod
    def discover(cls, plugin_dirs: list[str] | None = None) -> None:
        """Auto-discover all plugins in strix/plugins/*/."""
        base = Path(__file__).parent
        categories = _CATEGORIES if plugin_dirs is None else plugin_dirs

        for cat in categories:
            cat_path = base / cat
            if not cat_path.exists():
                continue
            for _, name, _ in pkgutil.iter_modules([str(cat_path)]):
                mod = importlib.import_module(f"strix.plugins.{cat}.{name}")
                for attr in dir(mod):
                    obj = getattr(mod, attr)
                    if (
                        isinstance(obj, type)
                        and issubclass(obj, BasePlugin)
                        and obj is not BasePlugin
                        and hasattr(obj, "name")
                    ):
                        instance = obj()
                        cls._plugins[instance.name] = instance
                        for tool in instance.register_tools():
                            cls._tool_owner[tool.name] = instance.name

    @classmethod
    def get(cls, name: str) -> BasePlugin | None:
        return cls._plugins.get(name)

    @classmethod
    def owner_of(cls, tool_name: str) -> BasePlugin | None:
        """Return the plugin that registered ``tool_name``, if any."""
        plugin_name = cls._tool_owner.get(tool_name)
        return cls._plugins.get(plugin_name) if plugin_name else None

    @classmethod
    def all(cls) -> dict[str, BasePlugin]:
        return cls._plugins.copy()

    @classmethod
    def by_category(cls, category: str) -> dict[str, BasePlugin]:
        return {k: v for k, v in cls._plugins.items() if v.category == category}

    @classmethod
    def _resolve(cls, plugin_names: list[str] | None) -> list[BasePlugin]:
        if plugin_names is None:
            return list(cls._plugins.values())
        return [cls._plugins[n] for n in plugin_names if n in cls._plugins]

    @classmethod
    def get_dockerfile(
        cls, plugin_names: list[str] | None = None, base_image: str | None = None
    ) -> str:
        """Generate combined Dockerfile from selected plugins.

        ``base_image`` defaults to the stock upstream sandbox image; callers
        building on top of the claude-code derived image (which already has
        the ``claude`` CLI baked in) should pass that image's tag instead.
        """
        image = base_image or "ghcr.io/usestrix/strix-sandbox:latest"
        base_df = f"FROM {image}\n# Auto-generated plugin layer\n"
        for p in cls._resolve(plugin_names):
            base_df += f"\n# --- {p.name} ({p.category}) ---\n"
            base_df += p.dockerfile_snippet() + "\n"
        return base_df

    @classmethod
    def get_tools(cls, plugin_names: list[str] | None = None) -> list[Tool]:
        """Aggregate all MCP tools from plugins."""
        tools: list[Tool] = []
        for p in cls._resolve(plugin_names):
            tools.extend(p.register_tools())
        return tools

    @classmethod
    def get_skills(cls, plugin_names: list[str] | None = None) -> str:
        """Aggregate all skills prompts."""
        sections = [
            f"### {p.name} ({p.category})\n{p.skills_prompt()}" for p in cls._resolve(plugin_names)
        ]
        return "\n\n".join(sections)
