"""Phase 0 discovery for the LocalLLM backend: what GPUs this host has, which
inference services are already running on it, and which models each of them
can serve.

Nothing here is hardcoded to a specific machine — GPU detection tries
``pynvml`` first (optional dependency, see the ``local-llm`` extra) and falls
back to parsing ``nvidia-smi`` CLI output; service discovery checks the
standard ports each engine documents (overridable via env vars so a non-default
port/host still works); file discovery walks standard model directories plus
whatever ``OLLAMA_MODELS`` points at. Everything is best-effort: a host with
no GPU, no services, and no model files still returns a (mostly empty)
:class:`DiscoveryReport` rather than raising.
"""

from __future__ import annotations

import contextlib
import logging
import os
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any

import httpx


if TYPE_CHECKING:
    from strix.backends.local_llm.worker_config import WorkerConfig


logger = logging.getLogger(__name__)

_HEALTH_TIMEOUT = 2.0
_MB = 1024 * 1024


# --------------------------------------------------------------------------
# GPUs
# --------------------------------------------------------------------------


@dataclass
class GPUInfo:
    index: int
    name: str
    total_mb: int
    used_mb: int
    free_mb: int


@dataclass
class GPUReport:
    gpus: list[GPUInfo] = field(default_factory=list)
    # How the numbers above were obtained — surfaced in --list-local-models /
    # error messages so a wrong reading is debuggable instead of mysterious.
    source: str = "none"

    @property
    def has_gpu(self) -> bool:
        return bool(self.gpus)

    @property
    def total_vram_mb(self) -> int:
        return sum(g.total_mb for g in self.gpus)

    @property
    def free_vram_mb(self) -> int:
        return sum(g.free_mb for g in self.gpus)

    @property
    def usable_vram_mb(self) -> int:
        """Free VRAM with a safety margin: 90% of free, minus a fixed 2 GiB
        reserve for KV-cache/runtime overhead. Never negative."""
        return max(0, int(self.free_vram_mb * 0.9) - 2048)

    @property
    def gpu_count(self) -> int:
        return len(self.gpus)


def discover_gpus() -> GPUReport:
    """Detect NVIDIA GPUs and their VRAM. Multi-GPU VRAM is summed for
    capacity-planning purposes; whether a *single* model can actually be
    split across GPUs is an engine concern (only vLLM does this today), not
    something this report claims."""
    gpus = _discover_gpus_pynvml()
    if gpus is not None:
        return GPUReport(gpus=gpus, source="pynvml")

    gpus = _discover_gpus_nvidia_smi()
    if gpus is not None:
        return GPUReport(gpus=gpus, source="nvidia-smi")

    return GPUReport(gpus=[], source="none")


def _discover_gpus_pynvml() -> list[GPUInfo] | None:
    try:
        import pynvml  # noqa: PLC0415 - optional dep, see `local-llm` extra
    except ImportError:
        return None

    try:
        pynvml.nvmlInit()
    except Exception:  # noqa: BLE001 - driver/lib present but unusable
        logger.debug("pynvml.nvmlInit() failed", exc_info=True)
        return None

    try:
        gpus = []
        count = pynvml.nvmlDeviceGetCount()
        for i in range(count):
            handle = pynvml.nvmlDeviceGetHandleByIndex(i)
            name = pynvml.nvmlDeviceGetName(handle)
            if isinstance(name, bytes):
                name = name.decode("utf-8", "replace")
            mem = pynvml.nvmlDeviceGetMemoryInfo(handle)
            gpus.append(
                GPUInfo(
                    index=i,
                    name=str(name),
                    total_mb=int(mem.total / _MB),
                    used_mb=int(mem.used / _MB),
                    free_mb=int(mem.free / _MB),
                )
            )
    except Exception:  # noqa: BLE001
        logger.debug("pynvml query failed", exc_info=True)
        return None
    finally:
        with contextlib.suppress(Exception):
            pynvml.nvmlShutdown()
    return gpus


def _discover_gpus_nvidia_smi() -> list[GPUInfo] | None:
    binary = shutil.which("nvidia-smi")
    if not binary:
        return None
    try:
        result = subprocess.run(  # noqa: S603
            [
                binary,
                "--query-gpu=index,name,memory.total,memory.used,memory.free",
                "--format=csv,noheader,nounits",
            ],
            capture_output=True,
            text=True,
            timeout=10,
            check=True,
        )
    except (OSError, subprocess.SubprocessError):
        logger.debug("nvidia-smi query failed", exc_info=True)
        return None

    gpus = []
    for line in result.stdout.strip().splitlines():
        parts = [p.strip() for p in line.split(",")]
        if len(parts) != 5:
            continue
        idx, name, total, used, free = parts
        try:
            gpus.append(
                GPUInfo(
                    index=int(idx),
                    name=name,
                    total_mb=int(float(total)),
                    used_mb=int(float(used)),
                    free_mb=int(float(free)),
                )
            )
        except ValueError:
            continue
    return gpus


# --------------------------------------------------------------------------
# Models (shared shape for anything discovery finds, regardless of source)
# --------------------------------------------------------------------------


@dataclass
class DiscoveredModel:
    """One model as reported by a service's own API, or found as a bare
    ``.gguf`` file. ``parameter_size``/``quantization`` are populated
    straight from the source when it hands them to us (Ollama does); when it
    doesn't, :mod:`strix.backends.local_llm.vram_calculator` derives them
    from the name/filename instead."""

    name: str
    source: str  # "ollama" | "vllm" | "llamacpp" | "tabbyapi" | "file"
    size_bytes: int | None = None
    loaded: bool = False
    path: str | None = None
    parameter_size: str | None = None  # e.g. "32B", as reported by the source
    quantization: str | None = None  # e.g. "Q4_K_M", as reported by the source
    base_url: str | None = None  # which service instance this came from


# --------------------------------------------------------------------------
# Services
# --------------------------------------------------------------------------


@dataclass
class ServiceInfo:
    name: str  # "ollama" | "vllm" | "llamacpp" | "tabbyapi"
    base_url: str
    healthy: bool
    models: list[DiscoveredModel] = field(default_factory=list)
    error: str | None = None
    # Remote-worker fields — unset (None/False) for a local service.
    worker_name: str | None = None
    auth: str | None = None
    total_vram_mb: int | None = None  # worker's configured total VRAM, if known
    usable_vram_mb: int | None = None  # same, after the 90%/-2GiB reserve
    insecure: bool = False  # non-local host with no auth configured


def _default_ollama_url() -> str:
    """Ollama's own CLI honors ``OLLAMA_HOST`` as ``host:port`` or a full
    URL — mirrored here so discovery agrees with whatever the user already
    configured for the `ollama` command itself."""
    host = os.environ.get("OLLAMA_HOST", "").strip()
    if not host:
        return "http://127.0.0.1:11434"
    if host.startswith(("http://", "https://")):
        return host.rstrip("/")
    return f"http://{host}"


# (env override, default base_url, health path) per engine. Health paths are
# deliberately distinct from the model-listing endpoints below — a service
# that responds on its model-listing path but fails a dedicated health check
# (e.g. mid-startup) should not be reported as available.
_SERVICE_DEFS: tuple[tuple[str, str, str, str], ...] = (
    ("ollama", "STRIX_OLLAMA_URL", "", "/"),
    ("vllm", "STRIX_VLLM_URL", "http://127.0.0.1:8000", "/health"),
    ("llamacpp", "STRIX_LLAMACPP_URL", "http://127.0.0.1:8080", "/health"),
    ("tabbyapi", "STRIX_TABBYAPI_URL", "http://127.0.0.1:5000", "/health"),
)


def _service_base_url(name: str, env_var: str, default: str) -> str:
    override = os.environ.get(env_var, "").strip()
    if override:
        return override.rstrip("/")
    if name == "ollama":
        return _default_ollama_url()
    return default


def discover_services(timeout: float = _HEALTH_TIMEOUT) -> list[ServiceInfo]:
    """Probe every known inference engine's default (or env-overridden)
    address. Only services that answer their health endpoint are inventoried
    for models — a closed port or a non-inference service squatting on the
    same port never gets to claim models it doesn't have."""
    services = []
    for name, env_var, default, health_path in _SERVICE_DEFS:
        base_url = _service_base_url(name, env_var, default)
        healthy, error = _check_health(base_url, health_path, timeout)
        service = ServiceInfo(name=name, base_url=base_url, healthy=healthy, error=error)
        if healthy:
            service.models = _list_models(name, base_url, timeout)
        services.append(service)
    return services


def _auth_headers(auth: str | None) -> dict[str, str]:
    return {"Authorization": f"Bearer {auth}"} if auth else {}


def _check_health(
    base_url: str, health_path: str, timeout: float, auth: str | None = None
) -> tuple[bool, str | None]:
    try:
        with httpx.Client(timeout=timeout, headers=_auth_headers(auth)) as client:
            resp = client.get(f"{base_url}{health_path}")
    except httpx.HTTPError as exc:
        return False, str(exc)
    # Ollama's root path replies 200 with a plain-text banner; the
    # OpenAI-compatible /health endpoints reply 200 with a small JSON/plain
    # body. Anything other than 200 means either nothing valid answered on
    # that port, or the service isn't ready yet.
    if resp.status_code == 200:
        return True, None
    return False, f"HTTP {resp.status_code}"


def _list_models(
    name: str, base_url: str, timeout: float, auth: str | None = None
) -> list[DiscoveredModel]:
    try:
        if name == "ollama":
            return _list_ollama_models(base_url, timeout, auth)
        return _list_openai_compatible_models(name, base_url, timeout, auth)
    except httpx.HTTPError as exc:
        logger.debug("Listing models for %s at %s failed: %s", name, base_url, exc)
        return []


def _list_ollama_models(
    base_url: str, timeout: float, auth: str | None = None
) -> list[DiscoveredModel]:
    with httpx.Client(timeout=timeout, headers=_auth_headers(auth)) as client:
        tags_resp = client.get(f"{base_url}/api/tags")
        tags_resp.raise_for_status()
        tags = tags_resp.json().get("models", [])

        loaded_names: set[str] = set()
        with contextlib.suppress(httpx.HTTPError):
            ps_resp = client.get(f"{base_url}/api/ps")
            ps_resp.raise_for_status()
            loaded_names = {m.get("name", "") for m in ps_resp.json().get("models", [])}

    models = []
    for entry in tags:
        details = entry.get("details") or {}
        model_name = entry.get("name", "")
        models.append(
            DiscoveredModel(
                name=model_name,
                source="ollama",
                size_bytes=entry.get("size"),
                loaded=model_name in loaded_names,
                parameter_size=details.get("parameter_size"),
                quantization=details.get("quantization_level"),
                base_url=base_url,
            )
        )
    return models


def _list_openai_compatible_models(
    name: str, base_url: str, timeout: float, auth: str | None = None
) -> list[DiscoveredModel]:
    """vLLM/llama.cpp/TabbyAPI all expose ``/v1/models``. Each of these
    engines serves at most a handful of models per process (typically
    exactly one), and whatever they list there is, by construction, already
    loaded and ready to serve — unlike Ollama, there is no separate
    installed-but-unloaded state to distinguish."""
    with httpx.Client(timeout=timeout, headers=_auth_headers(auth)) as client:
        resp = client.get(f"{base_url}/v1/models")
        resp.raise_for_status()
        data = resp.json().get("data", [])
    return [
        DiscoveredModel(
            name=entry.get("id", ""),
            source=name,
            loaded=True,
            base_url=base_url,
        )
        for entry in data
        if entry.get("id")
    ]


# --------------------------------------------------------------------------
# Remote workers (a GPU on another machine, e.g. a home PC reached over
# Tailscale/WireGuard while Strix itself runs on a GPU-less VPS)
# --------------------------------------------------------------------------

_HEALTH_PATH_BY_TYPE = {name: health_path for name, _env, _default, health_path in _SERVICE_DEFS}


def discover_remote_workers(
    workers: list[WorkerConfig], timeout: float = _HEALTH_TIMEOUT
) -> list[ServiceInfo]:
    """Health-check + inventory every configured remote worker, exactly like
    :func:`discover_services` does for localhost — just over the network,
    against whatever ``host:port`` each worker's config gives, with its
    bearer token (if any) attached to every request."""
    services = []
    for worker in workers:
        health_path = _HEALTH_PATH_BY_TYPE.get(worker.type, "/health")
        healthy, error = _check_health(worker.base_url, health_path, timeout, worker.auth)
        insecure = not worker.is_local and not worker.auth
        service = ServiceInfo(
            name=worker.type,
            base_url=worker.base_url,
            healthy=healthy,
            error=error,
            worker_name=worker.name,
            auth=worker.auth,
            total_vram_mb=worker.vram_mb,
            usable_vram_mb=worker.usable_vram_mb,
            insecure=insecure,
        )
        if healthy:
            service.models = _list_models(worker.type, worker.base_url, timeout, worker.auth)
        services.append(service)
    return services


# --------------------------------------------------------------------------
# Bare .gguf files on disk
# --------------------------------------------------------------------------


def _gguf_search_dirs() -> list[Path]:
    """Standard directories a self-hosted model might live in, plus
    whatever ``OLLAMA_MODELS`` points at. Ollama's own store under
    ``~/.ollama/models`` keeps blobs under content hashes rather than
    human-readable ``.gguf`` filenames — those are already inventoried far
    more richly via ``/api/tags`` above — but a stray Modelfile-adjacent
    ``.gguf`` (or a manually managed directory) still gets picked up here.
    """
    home = Path.home()
    candidates = [
        home / ".ollama" / "models",
        home / "models",
        Path("/models"),
    ]
    ollama_models_env = os.environ.get("OLLAMA_MODELS", "").strip()
    if ollama_models_env:
        candidates.append(Path(ollama_models_env))
    seen: set[Path] = set()
    dirs = []
    for path in candidates:
        resolved = path.expanduser()
        if resolved in seen:
            continue
        seen.add(resolved)
        if resolved.is_dir():
            dirs.append(resolved)
    return dirs


def discover_gguf_files(max_depth: int = 4) -> list[DiscoveredModel]:
    models: list[DiscoveredModel] = []
    for base in _gguf_search_dirs():
        base_depth = len(base.parts)
        try:
            for path in base.rglob("*.gguf"):
                if len(path.parts) - base_depth > max_depth:
                    continue
                try:
                    size = path.stat().st_size
                except OSError:
                    continue
                models.append(
                    DiscoveredModel(
                        name=path.stem,
                        source="file",
                        size_bytes=size,
                        path=str(path),
                    )
                )
        except OSError:
            logger.debug("Could not scan %s for .gguf files", base, exc_info=True)
    return models


# --------------------------------------------------------------------------
# Everything together
# --------------------------------------------------------------------------


@dataclass
class DiscoveryReport:
    gpu: GPUReport
    services: list[ServiceInfo] = field(default_factory=list)
    file_models: list[DiscoveredModel] = field(default_factory=list)

    @property
    def all_models(self) -> list[DiscoveredModel]:
        models = list(self.file_models)
        for service in self.services:
            if service.healthy:
                models.extend(service.models)
        return models

    @property
    def healthy_services(self) -> list[ServiceInfo]:
        return [s for s in self.services if s.healthy]

    @property
    def insecure_services(self) -> list[ServiceInfo]:
        """Remote workers reachable with no bearer token — flagged so the
        backend can force a confirmation before actually sending anything to
        them (see ``backend.py``)."""
        return [s for s in self.services if s.healthy and s.insecure]

    def as_dict(self) -> dict[str, Any]:
        """JSON-serializable summary, for logging/telemetry-free debugging
        (no telemetry is sent by this backend — see the module docstring in
        ``backend.py``)."""
        return {
            "gpu": {
                "source": self.gpu.source,
                "gpu_count": self.gpu.gpu_count,
                "total_vram_mb": self.gpu.total_vram_mb,
                "free_vram_mb": self.gpu.free_vram_mb,
                "usable_vram_mb": self.gpu.usable_vram_mb,
            },
            "services": [
                {
                    "name": s.name,
                    "worker_name": s.worker_name,
                    "base_url": s.base_url,
                    "healthy": s.healthy,
                    "model_count": len(s.models),
                    "insecure": s.insecure,
                }
                for s in self.services
            ],
            "file_model_count": len(self.file_models),
        }


def run_discovery(
    timeout: float = _HEALTH_TIMEOUT, workers: list[WorkerConfig] | None = None
) -> DiscoveryReport:
    """The single entrypoint the backend/CLI call: local GPUs, local services,
    remote workers (from ``~/.strix/config.yaml`` unless ``workers`` is given
    explicitly — e.g. a ``--remote-host`` quick-setup override), and bare
    model files. Every service is health-checked before its models are
    trusted."""
    if workers is None:
        from strix.backends.local_llm.worker_config import load_workers  # noqa: PLC0415

        workers = load_workers()

    gpu = discover_gpus()
    services = discover_services(timeout=timeout)
    if workers:
        services += discover_remote_workers(workers, timeout=timeout)
    file_models = discover_gguf_files()
    return DiscoveryReport(gpu=gpu, services=services, file_models=file_models)
