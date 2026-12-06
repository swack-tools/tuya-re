"""Config.toml reading and writing for tuya-re.

The file is namespaced with one section per device class:

    [fingerbots]        default + devices.<name>:
                        device_id / uuid / local_key / product_id
    [switches]          default + devices.<name>:
                        device_id / local_key / product_id (+ version / ip)
    [ir_blasters]       default + devices.<name>:
                        device_id / uuid / local_key / product_id
    [gateway]           device_id / ip / local_key / version, plus
                        [gateway.fingerbots] default + devices.<name>:
                        device_id / node_id

Extra per-device keys (model, tuya_name, ...) are ignored on load. The writer
below preserves them, plus the `# created by` provenance comments.
"""

import tomllib
from dataclasses import dataclass
from pathlib import Path

DEFAULT_PATH = Path(__file__).resolve().parents[2] / "config.toml"

PROVENANCE = "created by tuya-re"


@dataclass(frozen=True)
class Credentials:
    device_id: str
    uuid: str
    local_key: str
    product_id: str
    name: str = ""


@dataclass(frozen=True)
class SwitchCredentials:
    device_id: str
    local_key: str
    product_id: str
    name: str = ""
    version: str | None = None
    ip: str | None = None


@dataclass(frozen=True)
class GatewayFingerbot:
    device_id: str
    node_id: str
    name: str = ""


@dataclass(frozen=True)
class Config:
    devices: dict
    default: str | None


@dataclass(frozen=True)
class GatewayConfig:
    device_id: str
    ip: str
    local_key: str
    version: str
    fingerbots: Config


def _load(path: Path) -> dict:
    if not path.is_file():
        return {}
    with open(path, "rb") as fh:
        return tomllib.load(fh)


def _section(data: dict, key: str, make) -> Config:
    section = data.get(key) or {}
    devices = {name: make(d, name) for name, d in section.get("devices", {}).items()}
    return Config(devices=devices, default=section.get("default"))


def _credentials(data: dict, name: str) -> Credentials:
    return Credentials(
        device_id=data.get("device_id", ""),
        uuid=data.get("uuid", ""),
        local_key=data.get("local_key", ""),
        product_id=data.get("product_id", ""),
        name=name,
    )


def _switch_credentials(data: dict, name: str) -> SwitchCredentials:
    version = data.get("version")
    return SwitchCredentials(
        device_id=data.get("device_id", ""),
        local_key=data.get("local_key", ""),
        product_id=data.get("product_id", ""),
        name=name,
        version=str(version) if version is not None else None,
        ip=data.get("ip"),
    )


def _gateway_fingerbot(data: dict, name: str) -> GatewayFingerbot:
    return GatewayFingerbot(
        device_id=data.get("device_id", ""),
        node_id=data.get("node_id", ""),
        name=name,
    )


def load_fingerbots(path: Path = DEFAULT_PATH) -> Config:
    return _section(_load(path), "fingerbots", _credentials)


def load_switches(path: Path = DEFAULT_PATH) -> Config:
    return _section(_load(path), "switches", _switch_credentials)


def load_ir_blasters(path: Path = DEFAULT_PATH) -> Config:
    return _section(_load(path), "ir_blasters", _credentials)


def load_gateway(path: Path = DEFAULT_PATH) -> GatewayConfig | None:
    section = _load(path).get("gateway")
    if not section:
        return None
    return GatewayConfig(
        device_id=section["device_id"],
        ip=section["ip"],
        local_key=section["local_key"],
        version=str(section["version"]),
        fingerbots=_section(section, "fingerbots", _gateway_fingerbot),
    )


def select_devices(config: Config, name: str | None) -> list:
    """Resolve a --device selector to one or more devices.

    ``"all"`` returns every device; ``None`` returns the default (or the sole
    device if only one is configured); any other value selects by name.
    """
    if not config.devices:
        raise ValueError("no matching devices configured in config.toml")
    if name == "all":
        return list(config.devices.values())
    if name is None:
        if config.default and config.default in config.devices:
            return [config.devices[config.default]]
        if len(config.devices) == 1:
            return [next(iter(config.devices.values()))]
        raise ValueError(
            "multiple devices configured; pass --device <name> or --device "
            f"all. known: {sorted(config.devices)}"
        )
    try:
        return [config.devices[name]]
    except KeyError:
        raise ValueError(
            f"unknown device {name!r}; known: {sorted(config.devices)} (or 'all')"
        ) from None


# --- writing -------------------------------------------------------------


def _quote(value) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, str):
        return f'"{value}"'
    return str(value)


def provenance_comment() -> str:
    """The `# created by tuya-re ...` line, with UTC time and host."""
    import socket
    from datetime import UTC, datetime

    stamp = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    try:
        host = socket.gethostname()
    except OSError:
        host = "unknown"
    return f"{PROVENANCE} at {stamp} on host {host}"


def write_switches(path: Path, devices: list[dict], header: str) -> int:
    """Merge `devices` into [switches] of `path`; return how many changed.

    Existing values win, so a good key is never clobbered. Each new or touched
    block gets the provenance comment above it; the file gets one at the top
    when it has none.
    """
    data = _load(path) if path.is_file() else {}
    section = data.setdefault("switches", {})
    table = section.setdefault("devices", {})
    touched: list[str] = []
    for dev in devices:
        did = dev.get("id") or dev.get("device_id")
        if not did:
            continue
        name = next(
            (
                n
                for n, v in table.items()
                if isinstance(v, dict) and v.get("device_id") == did
            ),
            did,
        )
        entry = table.get(name)
        if not isinstance(entry, dict):
            entry = table[name] = {}
        before = dict(entry)
        entry.setdefault("device_id", did)
        for key in (
            "device_id",
            "local_key",
            "ip",
            "host",
            "mac",
            "version",
            "product_id",
            "uuid",
        ):
            value = dev.get(key, "")
            if value and not entry.get(key):
                entry[key] = value
        if entry != before:
            touched.append(name)
    if not section.get("default") and table:
        section["default"] = next(iter(table))
    _dump(path, data, header, touched)
    return len(touched)


def _dump(path: Path, data: dict, header: str, touched: list[str]) -> None:
    try:
        import tomli_w

        body = tomli_w.dumps(data)
    except ImportError:  # minimal writer, enough for the flat tables we use
        body = _mini_toml(data)
    lines = [f"# {header}"]
    for raw in body.splitlines():
        if raw.startswith("[switches.devices.") and raw.endswith("]"):
            name = raw[len("[switches.devices.") : -1]
            if name in touched:
                lines += ["", f"# {header}"]
        lines.append(raw)
    path.write_text("\n".join(lines).strip() + "\n", encoding="utf-8")


def _mini_toml(data: dict, prefix: str = "") -> str:
    """Emit a sectioned TOML document without third-party writers."""
    lines: list[str] = []
    scalars = {k: v for k, v in data.items() if not isinstance(v, dict)}
    tables = {k: v for k, v in data.items() if isinstance(v, dict)}
    if prefix:
        lines.append(f"[{prefix}]")
    for key, value in scalars.items():
        lines.append(f"{key} = {_quote(value)}")
    for key, value in tables.items():
        name = f"{prefix}.{key}" if prefix else key
        lines += ["", f"[{name}]"]
        for sub_key, sub_value in value.items():
            if not isinstance(sub_value, dict):
                lines.append(f"{sub_key} = {_quote(sub_value)}")
        for k, v in ((k, v) for k, v in value.items() if isinstance(v, dict)):
            lines += ["", *_mini_toml(v, f"{name}.{k}").splitlines()]
    return "\n".join(lines)
