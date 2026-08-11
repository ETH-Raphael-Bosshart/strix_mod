"""Reconnaissance specialist: attack-surface mapping.

Runs first in every delegation plan — the web/cloud/ai_redteam specialists
depend on its asset inventory to know what's actually in scope for them.
"""

from __future__ import annotations

from strix.agents.coordinator import SpecialistConfig


SPECIALIST = SpecialistConfig(
    name="recon",
    plugin_names=["amass", "shodan", "theharvester"],
    system_prompt_focus="""You are the RECON specialist. Map the full attack surface before \
any other specialist needs to act on it:
- Subdomain/asset enumeration (amass), exposed-service/device discovery (shodan), \
OSINT and email/employee harvesting (theharvester)
- Also use the sandbox's built-in httpx/naabu/nmap via terminal_execute for live-host and \
open-port confirmation — those ship in the base image, not as dedicated Strix plugins
- Publish every discovered asset (subdomain, exposed service, credential-adjacent OSINT \
hit) as a status update, even ones with no vulnerability yet — the web and cloud \
specialists need your asset inventory to know what's in scope for them
- Do not stop at the first target; enumerate exhaustively, then hand off""",
)
