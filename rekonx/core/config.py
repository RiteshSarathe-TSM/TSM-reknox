"""Runtime configuration and API key management."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

CONFIG_DIR = Path.home() / ".rekonx"
CONFIG_FILE = CONFIG_DIR / "config.yaml"

DEFAULT_USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
)

TOP_PORTS = [
    21, 22, 23, 25, 53, 80, 81, 110, 111, 113, 135, 139, 143, 179, 199,
    443, 445, 465, 514, 515, 548, 554, 587, 631, 646, 873, 990, 993, 995,
    1025, 1026, 1027, 1028, 1029, 1110, 1433, 1720, 1723, 1755, 1900,
    2000, 2001, 2049, 2121, 2717, 3000, 3128, 3306, 3389, 3986, 4899,
    5000, 5009, 5051, 5060, 5101, 5190, 5357, 5432, 5631, 5666, 5800,
    5900, 5901, 6000, 6001, 6646, 7070, 8000, 8008, 8009, 8080, 8081,
    8443, 8888, 9090, 9100, 9200, 9999, 10000, 27017, 27018, 28017,
    32768, 49152, 49153, 49154, 49155, 49156, 49157,
]

SERVICE_MAP = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns",
    80: "http", 110: "pop3", 111: "rpcbind", 135: "msrpc", 139: "netbios",
    143: "imap", 443: "https", 445: "smb", 465: "smtps", 587: "submission",
    993: "imaps", 995: "pop3s", 1433: "mssql", 1723: "pptp",
    3000: "grafana/node", 3306: "mysql", 3389: "rdp", 5432: "postgresql",
    5900: "vnc", 6379: "redis", 8000: "http-alt", 8080: "http-proxy",
    8443: "https-alt", 8888: "http-alt2", 9090: "prometheus",
    9200: "elasticsearch", 27017: "mongodb",
}


@dataclass
class RekonXConfig:
    """Holds all runtime configuration."""

    max_concurrency: int = 100
    dns_concurrency: int = 500
    request_timeout: int = 10
    dns_timeout: int = 5
    user_agent: str = DEFAULT_USER_AGENT
    rate_limit_per_second: float = 20.0
    resolve_ips: bool = True
    verify_ssl: bool = False
    passive_only: bool = False
    active_only: bool = False
    ports_enabled: bool = True
    tech_detect_enabled: bool = True
    cert_check_enabled: bool = True
    header_audit_enabled: bool = True
    wordlist_path: str | None = None
    output_format: str = "json"
    output_file: str | None = None
    verbose: bool = False
    api_keys: dict[str, str] = field(default_factory=dict)

    def load_config_file(self) -> None:
        if CONFIG_FILE.exists():
            with open(CONFIG_FILE) as f:
                data = yaml.safe_load(f) or {}
            if "api_keys" in data and isinstance(data["api_keys"], dict):
                for k, v in data["api_keys"].items():
                    if k not in self.api_keys:
                        self.api_keys[k] = v
            for key in ("max_concurrency", "dns_concurrency", "request_timeout",
                        "rate_limit_per_second", "user_agent"):
                if key in data:
                    setattr(self, key, data[key])

    def load_env_keys(self) -> None:
        env_map = {
            "REKONX_VT_KEY": "virustotal",
            "REKONX_ST_KEY": "securitytrails",
            "REKONX_SHODAN_KEY": "shodan",
        }
        for env_var, key_name in env_map.items():
            val = os.environ.get(env_var)
            if val:
                self.api_keys[key_name] = val

    def get_api_key(self, name: str) -> str | None:
        return self.api_keys.get(name)


def save_config(data: dict[str, Any]) -> None:
    CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    existing: dict[str, Any] = {}
    if CONFIG_FILE.exists():
        with open(CONFIG_FILE) as f:
            existing = yaml.safe_load(f) or {}
    existing.update(data)
    with open(CONFIG_FILE, "w") as f:
        yaml.safe_dump(existing, f, default_flow_style=False)


def load_or_create_config(**overrides: Any) -> RekonXConfig:
    cfg = RekonXConfig()
    cfg.load_config_file()
    cfg.load_env_keys()
    for k, v in overrides.items():
        if v is not None and hasattr(cfg, k):
            setattr(cfg, k, v)
    return cfg
