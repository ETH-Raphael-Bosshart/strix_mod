"""Base class for all Strix plugins."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import TYPE_CHECKING, Any


if TYPE_CHECKING:
    from mcp.types import Tool


class BasePlugin(ABC):
    """Every Strix plugin implements this interface."""

    name: str
    category: str  # recon, web, cloud, exploit, ad, traffic, misc
    version: str = "1.0.0"

    @abstractmethod
    def dockerfile_snippet(self) -> str:
        """Return Dockerfile lines to install this plugin's tools."""
        raise NotImplementedError

    @abstractmethod
    def register_tools(self) -> list[Tool]:
        """Return MCP Tool definitions that Claude can call."""
        raise NotImplementedError

    @abstractmethod
    def skills_prompt(self) -> str:
        """Return instructions for WHEN and HOW to use this plugin."""
        raise NotImplementedError

    def build_command(self, tool_name: str, arguments: dict[str, Any]) -> str:
        """Return the shell command to run inside the sandbox for this tool call.

        This is the execution counterpart to ``register_tools()``'s schemas:
        without it a plugin's tools would be listable but never actually
        runnable (there'd be nothing to route a call to). Every concrete
        plugin below implements this for each tool name it registers.
        """
        raise NotImplementedError(f"{self.name} has no build_command for {tool_name!r}")

    def validate_prerequisites(self) -> list[str]:
        """Return list of missing prerequisites (optional)."""
        return []

    def pre_scan_hook(self, _target: str, _scan_mode: str) -> dict[str, Any]:
        """Called before scan starts (optional)."""
        return {}

    def post_scan_hook(self, _report_path: str) -> None:
        """Called after scan completes (optional)."""
        return
