"""Remote inference-worker configuration.

A worker is a machine other than the one Strix itself is running on — e.g. a
home PC with a GPU, reached over Tailscale/WireGuard while Strix runs on a
GPU-less VPS. Configured in ``~/.strix/config.yaml`` (a plain, standalone
YAML file — deliberately *not* squeezed into ``~/.strix/cli-config.json``,
which is a flat env-var bag and has no good shape for a list of worker
objects):

    local_llm:
      workers:
        - name: "home-3090"
          host: "100.x.x.x"      # Tailscale IP, public IP, or localhost
          port: 11434
          type: "ollama"          # ollama | llamacpp | vllm | tabbyapi
          auth: "sk-xxx"          # optional bearer token
          vram_mb: 24576          # optional: this worker's total VRAM

A single ad-hoc worker can also be supplied straight on the command line
with ``--remote-host``/``--remote-port``/``--remote-type``/``--remote-auth``
(see ``strix/interface/cli_args.py``), which skips the config file entirely.
"""

from __future__ import annotations

import logging
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml


logger = logging.getLogger(__name__)

_DEFAULT_CONFIG_PATH = Path.home() / ".strix" / "config.yaml"
_LOCAL_HOSTNAMES = {"localhost", "127.0.0.1", "::1", "0.0.0.0"}

_VALID_TYPES = ("ollama", "llamacpp", "vllm", "tabbyapi")


@dataclass(frozen=True)
class WorkerConfig:
    name: str
    host: str
    port: int
    type: str = "ollama"
    auth: str | None = None
    vram_mb: int | None = None

    @property
    def base_url(self) -> str:
        return f"http://{self.host}:{self.port}"

    @property
    def is_local(self) -> bool:
        return self.host in _LOCAL_HOSTNAMES

    @property
    def usable_vram_mb(self) -> int | None:
        """Same 90%-of-total-minus-2GiB budget discovery.GPUReport uses for
        the local GPU, applied to this worker's *configured* total VRAM.
        ``None`` when no ``vram_mb`` was configured — capacity is unknown."""
        if self.vram_mb is None:
            return None
        return max(0, int(self.vram_mb * 0.9) - 2048)


def _config_path() -> Path:
    override = os.environ.get("STRIX_CONFIG_YAML", "").strip()
    return Path(override).expanduser() if override else _DEFAULT_CONFIG_PATH


def _parse_worker(entry: dict[str, Any]) -> WorkerConfig | None:
    try:
        name = str(entry["name"])
        host = str(entry["host"])
    except KeyError as exc:
        logger.warning("Skipping worker config entry missing %s: %r", exc, entry)
        return None

    worker_type = str(entry.get("type", "ollama")).strip().lower()
    if worker_type not in _VALID_TYPES:
        logger.warning(
            "Worker %r has unknown type %r (expected one of %s) — skipping",
            name, worker_type, ", ".join(_VALID_TYPES),
        )
        return None

    try:
        port = int(entry.get("port", 11434))
    except (TypeError, ValueError):
        logger.warning("Worker %r has a non-numeric port %r — skipping", name, entry.get("port"))
        return None

    vram_mb = entry.get("vram_mb")
    try:
        vram_mb = int(vram_mb) if vram_mb is not None else None
    except (TypeError, ValueError):
        logger.warning("Worker %r has a non-numeric vram_mb %r — ignoring it", name, vram_mb)
        vram_mb = None

    auth = entry.get("auth")
    return WorkerConfig(
        name=name,
        host=host,
        port=port,
        type=worker_type,
        auth=str(auth) if auth else None,
        vram_mb=vram_mb,
    )


def load_workers(path: Path | None = None) -> list[WorkerConfig]:
    """Parse ``local_llm.workers`` from ``~/.strix/config.yaml`` (or
    ``$STRIX_CONFIG_YAML``). Missing file or missing key -> ``[]``, not an
    error — remote workers are opt-in."""
    config_path = path or _config_path()
    if not config_path.is_file():
        return []

    try:
        data = yaml.safe_load(config_path.read_text(encoding="utf-8")) or {}
    except (yaml.YAMLError, OSError) as exc:
        logger.warning("Could not read/parse %s: %s", config_path, exc)
        return []
    if not isinstance(data, dict):
        return []

    local_llm = data.get("local_llm")
    if not isinstance(local_llm, dict):
        return []
    raw_workers = local_llm.get("workers")
    if not isinstance(raw_workers, list):
        return []

    workers = []
    for entry in raw_workers:
        if not isinstance(entry, dict):
            logger.warning("Skipping non-mapping worker config entry: %r", entry)
            continue
        worker = _parse_worker(entry)
        if worker is not None:
            workers.append(worker)
    return workers


__all__ = ["WorkerConfig", "load_workers"]
