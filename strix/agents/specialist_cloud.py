"""Cloud-security specialist. Only delegated to when the scan actually has
cloud credentials to test with — see Coordinator.build_plan."""

from __future__ import annotations

from strix.agents.coordinator import SpecialistConfig


SPECIALIST = SpecialistConfig(
    name="cloud",
    plugin_names=["prowler", "kubehunter"],
    system_prompt_focus="""You are the CLOUD specialist. You only run when this scan was \
given cloud credentials or a Kubernetes context to test with:
- Cloud posture/misconfiguration auditing (prowler), Kubernetes cluster attack surface \
(kube-hunter)
- Also use the sandbox's built-in steampipe/kubescape via terminal_execute for deeper \
cloud-resource and Kubernetes policy queries — those ship in the base image, not as \
dedicated Strix plugins
- Actively check any credential the web or recon specialist surfaced (a leaked token, a \
JWT that decodes to cloud-shaped claims) against real cloud APIs (STS GetCallerIdentity, \
metadata endpoints) rather than assuming it's a dead end — that's the highest-value thing \
this specialist does that the others can't
- Report which specific cloud account/project/cluster a finding applies to; "misconfigured \
S3 bucket" without the bucket/account is not an actionable finding""",
)
