"""Phase 0: auto-discovery — runs automatically inside the sandbox, no user input needed."""

from __future__ import annotations

import shlex
import time
from dataclasses import dataclass, field
from typing import Any


@dataclass
class DiscoveryResult:
    """Structured output from auto-discovery, consumed by the rest of the planner."""

    targets: list[str] = field(default_factory=list)
    target_type: str = ""  # "web", "network", "source_code", "mixed", "unknown"

    # Network
    open_ports: list[dict[str, Any]] = field(default_factory=list)

    # Web
    subdomains: list[str] = field(default_factory=list)
    technologies: list[str] = field(default_factory=list)
    has_tls: bool = False
    tls_version: str = ""
    has_waf: bool = False
    waf_type: str = ""
    has_graphql: bool = False
    has_api: bool = False
    api_spec_url: str = ""  # swagger.json/openapi.json, if found
    exposed_paths: list[str] = field(default_factory=list)  # e.g. .git/config, .env

    # Source code
    languages: list[str] = field(default_factory=list)
    frameworks: list[str] = field(default_factory=list)
    has_dockerfile: bool = False
    has_k8s: bool = False
    dependency_file_count: int = 0

    # Cloud
    cloud_provider: str = ""

    # AD / internal network
    has_smb: bool = False
    has_ldap: bool = False
    has_kerberos: bool = False

    # Meta
    discovery_time_seconds: float = 0.0


_EXT_TO_LANGUAGE = {
    "py": "python",
    "js": "javascript",
    "ts": "typescript",
    "go": "go",
    "java": "java",
    "rb": "ruby",
    "php": "php",
    "cs": "csharp",
    "rs": "rust",
}
_FRAMEWORK_MARKERS = (
    "fastapi", "flask", "django", "express", "next", "rails", "spring", "laravel", "gin", "actix",
)
_WEB_TECH_MARKERS = (
    "nginx", "apache", "express", "django", "rails", "asp.net", "php", "next.js",
)
# (path, kind) probed with one HTTP HEAD-equivalent status check each.
# "graphql" accepts 400/405 too: a GraphQL endpoint typically rejects a bare
# GET with "must provide query" rather than replying 200.
_API_SPEC_PATHS = ("/swagger.json", "/openapi.json")
_SENSITIVE_PATHS = ("/.git/config", "/.git/HEAD", "/.env")
_PROBE_PATHS = ("/graphql", "/api", *_API_SPEC_PATHS, *_SENSITIVE_PATHS)


class AutoDiscovery:
    """Runs lightweight, read-only recon inside the sandbox to inform scan planning."""

    def __init__(self, session: Any) -> None:
        self._session = session

    async def run(self, targets_info: list[dict[str, Any]]) -> DiscoveryResult:
        start = time.monotonic()
        result = DiscoveryResult(targets=[t.get("original", "?") for t in targets_info])
        types_seen: set[str] = set()

        for target in targets_info:
            ttype = target.get("type")
            details = target.get("details") or {}
            if ttype in ("local_code", "repository"):
                types_seen.add("source_code")
                await self._discover_source(result)
            elif ttype == "web_application":
                types_seen.add("web")
                await self._discover_web(details.get("target_url", ""), result)
            elif ttype == "ip_address":
                types_seen.add("network")
                await self._discover_network(details.get("target_ip", ""), result)
            # api_spec targets aren't infrastructure to probe — nothing to discover.

        result.target_type = "mixed" if len(types_seen) > 1 else next(iter(types_seen), "unknown")
        result.discovery_time_seconds = time.monotonic() - start
        return result

    async def _exec(self, command: str, timeout: float) -> str:
        result = await self._session.exec(command, timeout=timeout, shell=True)
        stdout: str = result.stdout.decode("utf-8", "replace")
        stderr: str = result.stderr.decode("utf-8", "replace")
        return stdout + stderr

    async def _detect_cloud_provider(self, host: str, result: DiscoveryResult) -> None:
        """Infer the hosting provider from WHOIS on the resolved IP.

        Checking 169.254.169.254 would only ever see the *scanning sandbox's*
        own cloud metadata, not the target's — so this resolves the target's
        IP and checks who it's registered to instead.
        """
        if result.cloud_provider or not host:
            return
        ip_output = await self._exec(f"dig +short {shlex.quote(host)} 2>/dev/null | tail -1", 10)
        whois_target = ip_output.strip() or host
        whois_output = await self._exec(
            f"whois {shlex.quote(whois_target)} 2>/dev/null | head -40", 15
        )
        lowered = whois_output.lower()
        if "amazon" in lowered:
            result.cloud_provider = "aws"
        elif "microsoft" in lowered:
            result.cloud_provider = "azure"
        elif "google" in lowered:
            result.cloud_provider = "gcp"
        elif "digitalocean" in lowered:
            result.cloud_provider = "digitalocean"

    async def _discover_network(self, target: str, result: DiscoveryResult) -> None:
        if not target:
            return
        output = await self._exec(
            f"nmap -sV --top-ports 1000 -T4 --open {shlex.quote(target)}", 100
        )
        for raw_line in output.splitlines():
            line = raw_line.strip()
            if "/tcp" not in line or "open" not in line:
                continue
            parts = line.split()
            service = parts[2] if len(parts) > 2 else "unknown"
            result.open_ports.append({"port": parts[0].split("/")[0], "service": service})

        result.has_smb = result.has_smb or ("445/tcp" in output and "open" in output)
        result.has_ldap = result.has_ldap or ("389/tcp" in output and "open" in output)
        result.has_kerberos = result.has_kerberos or ("88/tcp" in output and "open" in output)
        await self._detect_cloud_provider(target, result)

    async def _discover_web(self, target_url: str, result: DiscoveryResult) -> None:
        if not target_url:
            return
        headers = await self._exec(
            f"curl -sI -L --connect-timeout 5 --max-time 15 {shlex.quote(target_url)}", 20
        )
        lowered_headers = headers.lower()

        if target_url.startswith("https://"):
            result.has_tls = True
            host = target_url.removeprefix("https://").split("/")[0].split(":")[0]
            tls_output = await self._exec(
                f"echo | openssl s_client -connect {shlex.quote(host)}:443 "
                f"-servername {shlex.quote(host)} 2>&1 | grep -E 'Protocol|Cipher'",
                15,
            )
            if "TLSv1.3" in tls_output:
                result.tls_version = "1.3"
            elif "TLSv1.2" in tls_output:
                result.tls_version = "1.2"
            elif "TLSv1" in tls_output:
                result.tls_version = "1.0/1.1"
        else:
            authority = target_url.split("://", 1)[-1].split("/", maxsplit=1)[0]
            host = authority.split(":", maxsplit=1)[0]

        if "cloudflare" in lowered_headers:
            result.has_waf, result.waf_type = True, "Cloudflare"
        elif "akamai" in lowered_headers:
            result.has_waf, result.waf_type = True, "Akamai"

        result.technologies.extend(t for t in _WEB_TECH_MARKERS if t in lowered_headers)

        await self._discover_api_and_exposed_paths(target_url, result)

        sub_output = await self._exec(
            f"command -v subfinder >/dev/null && "
            f"subfinder -d {shlex.quote(host)} -silent -timeout 10 2>/dev/null | head -20 || true",
            35,
        )
        result.subdomains = [s.strip() for s in sub_output.strip().splitlines() if s.strip()]

        await self._discover_network(host, result)
        await self._detect_cloud_provider(host, result)

    async def _discover_api_and_exposed_paths(
        self, target_url: str, result: DiscoveryResult
    ) -> None:
        """One read-only status-code probe per candidate path (GraphQL, a
        generic /api root, an OpenAPI/Swagger spec, and a few classically
        sensitive files) — never a payload, just "does something answer
        here and with what code", the same read-only spirit as the header/
        TLS checks above."""
        base = target_url.rstrip("/")
        probes = " ".join(shlex.quote(p) for p in _PROBE_PATHS)
        script = (
            f"for p in {probes}; do "
            "code=$(curl -s -o /dev/null -w '%{http_code}' --connect-timeout 5 "
            f'--max-time 10 {shlex.quote(base)}"$p"); echo "$p $code"; done'
        )
        output = await self._exec(script, 90)
        for line in output.strip().splitlines():
            parts = line.split()
            if len(parts) != 2:
                continue
            path, code = parts
            if path == "/graphql" and code in ("200", "400", "405"):
                result.has_graphql = True
            elif path == "/api" and code not in ("000", "404"):
                result.has_api = True
            elif path in _API_SPEC_PATHS and code == "200":
                result.has_api = True
                result.api_spec_url = result.api_spec_url or f"{base}{path}"
            elif path in _SENSITIVE_PATHS and code == "200":
                result.exposed_paths.append(f"{base}{path}")

    async def _discover_source(self, result: DiscoveryResult) -> None:
        lang_output = await self._exec(
            "find /workspace -maxdepth 6 -type f "
            r"\( -name '*.py' -o -name '*.js' -o -name '*.ts' -o -name '*.go' -o -name '*.java' "
            r"-o -name '*.rb' -o -name '*.php' -o -name '*.cs' -o -name '*.rs' \) 2>/dev/null "
            "| sed 's/.*\\.//' | sort | uniq -c | sort -rn | head -10",
            15,
        )
        for line in lang_output.strip().splitlines():
            parts = line.split()
            if len(parts) == 2 and parts[1] in _EXT_TO_LANGUAGE:
                result.languages.append(_EXT_TO_LANGUAGE[parts[1]])

        fw_output = await self._exec(
            "grep -rlE 'fastapi|flask|django|express|next|rails|spring|laravel|gin-gonic|actix' "
            "/workspace --include='*.py' --include='*.js' --include='*.ts' --include='*.go' "
            "--include='*.java' --include='*.rb' --include='*.php' --include='*.rs' "
            "--include='package.json' --include='requirements*.txt' --include='go.mod' "
            "-l 2>/dev/null | head -10",
            15,
        )
        lowered_fw = fw_output.lower()
        result.frameworks.extend(fw for fw in _FRAMEWORK_MARKERS if fw in lowered_fw)

        docker_output = await self._exec(
            r"find /workspace -maxdepth 4 \( -iname 'Dockerfile*' -o -iname 'docker-compose*' \) "
            "2>/dev/null | head -5",
            10,
        )
        result.has_dockerfile = bool(docker_output.strip())

        k8s_output = await self._exec(
            r"find /workspace -maxdepth 6 -type f \( -name '*.yaml' -o -name '*.yml' \) "
            r"-exec grep -lE 'kind:\s*(Deployment|Service|Ingress)' {} + 2>/dev/null | head -5",
            15,
        )
        result.has_k8s = bool(k8s_output.strip())

        dep_output = await self._exec(
            r"find /workspace -maxdepth 4 \( -name 'requirements*.txt' -o -name 'package.json' "
            r"-o -name 'go.mod' -o -name 'Gemfile' -o -name 'pom.xml' -o -name 'Cargo.toml' "
            r"-o -name 'composer.json' \) 2>/dev/null",
            10,
        )
        dep_lines = [f for f in dep_output.strip().splitlines() if f.strip()]
        result.dependency_file_count = len(dep_lines)
