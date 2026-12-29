"""Untracked local inventory used by fail-closed pre-flight checks.

The inventory is the local `lab.local.yml` from docs/runbooks/lab-build.md §11, extended with
owner-recorded validation facts:

    validation:
      licensing_gates: {LIC-001: FAIL, LIC-002: PASS, ...}
      isolation_checks:
        - {id: I1, result: PASS, checked_at: "2026-12-28T10:00:00Z"}
        ...
      telemetry_max_age_minutes: 60
      isolation_max_age_minutes: 1440

No passwords or secrets belong in this file.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import yaml

REQUIRED_ISOLATION_CHECKS: tuple[str, ...] = ("I1", "I2", "I3", "I4", "I5")
DEFAULT_TELEMETRY_MAX_AGE = timedelta(minutes=60)
DEFAULT_ISOLATION_MAX_AGE = timedelta(hours=24)


class InventoryError(RuntimeError):
    """Raised when the local inventory is missing or cannot be parsed."""


@dataclass(frozen=True)
class IsolationCheck:
    check_id: str
    result: str
    checked_at: datetime | None


@dataclass(frozen=True)
class LabInventory:
    tenant_id: str
    ad_domain: str
    licensing_gates: dict[str, str] = field(default_factory=dict)
    isolation_checks: dict[str, IsolationCheck] = field(default_factory=dict)
    vms: dict[str, dict[str, Any]] = field(default_factory=dict)
    telemetry_max_age: timedelta = DEFAULT_TELEMETRY_MAX_AGE
    isolation_max_age: timedelta = DEFAULT_ISOLATION_MAX_AGE

    def entity_tokens(self) -> set[str]:
        tokens: set[str] = set()
        if self.ad_domain:
            tokens.add(self.ad_domain)
        for name, info in self.vms.items():
            if isinstance(name, str) and name:
                tokens.add(name)
            if isinstance(info, dict):
                for key in ("ip", "lan_ip", "hostname", "fqdn"):
                    value = info.get(key)
                    if isinstance(value, str) and value:
                        tokens.add(value)
        return {t.lower() for t in tokens if t}


def _parse_utc(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _normalise_checks(raw: Any) -> dict[str, IsolationCheck]:
    checks: dict[str, IsolationCheck] = {}
    if isinstance(raw, dict):
        for key, value in raw.items():
            if isinstance(value, dict):
                checks[str(key).upper()] = IsolationCheck(
                    str(key).upper(),
                    str(value.get("result", "")).upper(),
                    _parse_utc(value.get("checked_at")),
                )
        return checks
    if isinstance(raw, list):
        for item in raw:
            if not isinstance(item, dict) or not item.get("id"):
                continue
            check_id = str(item["id"]).upper()
            checks[check_id] = IsolationCheck(
                check_id,
                str(item.get("result", "")).upper(),
                _parse_utc(item.get("checked_at")),
            )
    return checks


def _minutes(section: dict[str, Any], key: str, default: timedelta) -> timedelta:
    value = section.get(key)
    if value is None:
        return default
    if not isinstance(value, (int, float)) or value <= 0:
        raise InventoryError(f"validation.{key} must be a positive number of minutes")
    return timedelta(minutes=float(value))


def parse_inventory(data: dict[str, Any]) -> LabInventory:
    if not isinstance(data, dict):
        raise InventoryError("inventory must be a YAML mapping")
    tenant = data.get("tenant") if isinstance(data.get("tenant"), dict) else {}
    ad = data.get("ad") if isinstance(data.get("ad"), dict) else {}
    validation = data.get("validation") if isinstance(data.get("validation"), dict) else {}

    tenant_id = str(tenant.get("tenant_id") or "").strip().lower()
    ad_domain = str(ad.get("dns_root") or ad.get("domain") or "").strip().lower()
    if not tenant_id:
        raise InventoryError("inventory.tenant.tenant_id is missing")
    if not ad_domain:
        raise InventoryError("inventory.ad.dns_root is missing")

    gates_raw = validation.get("licensing_gates") or data.get("licensing_gates") or {}
    if not isinstance(gates_raw, dict):
        raise InventoryError("validation.licensing_gates must be a mapping gate -> result")
    gates = {str(k).upper(): str(v).upper() for k, v in gates_raw.items()}

    vms = data.get("vms") if isinstance(data.get("vms"), dict) else {}
    return LabInventory(
        tenant_id=tenant_id,
        ad_domain=ad_domain,
        licensing_gates=gates,
        isolation_checks=_normalise_checks(validation.get("isolation_checks")),
        vms=dict(vms),
        telemetry_max_age=_minutes(validation, "telemetry_max_age_minutes", DEFAULT_TELEMETRY_MAX_AGE),
        isolation_max_age=_minutes(validation, "isolation_max_age_minutes", DEFAULT_ISOLATION_MAX_AGE),
    )


def load_inventory(path: Path) -> LabInventory:
    path = Path(path)
    if not path.is_file():
        raise InventoryError(f"local inventory not found: {path}")
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        raise InventoryError(f"cannot read local inventory {path}: {exc}") from None
    return parse_inventory(data)
