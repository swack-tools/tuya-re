"""Credential loading from config.toml.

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

Extra per-device keys (model, tuya_name, ...) are ignored.
"""

import tomllib
from dataclasses import dataclass
from pathlib import Path

DEFAULT_PATH = Path(__file__).resolve().parents[2] / "config.toml"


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
    with open(path, "rb") as fh:
        return tomllib.load(fh)


def _section(data: dict, key: str, make) -> Config:
    section = data.get(key) or {}
    devices = {name: make(d, name) for name, d in section.get("devices", {}).items()}
    return Config(devices=devices, default=section.get("default"))


def _credentials(data: dict, name: str) -> Credentials:
    return Credentials(
        device_id=data["device_id"],
        uuid=data["uuid"],
        local_key=data["local_key"],
        product_id=data["product_id"],
        name=name,
    )


def _switch_credentials(data: dict, name: str) -> SwitchCredentials:
    version = data.get("version")
    return SwitchCredentials(
        device_id=data["device_id"],
        local_key=data["local_key"],
        product_id=data["product_id"],
        name=name,
        version=str(version) if version is not None else None,
        ip=data.get("ip"),
    )


def _gateway_fingerbot(data: dict, name: str) -> GatewayFingerbot:
    return GatewayFingerbot(
        device_id=data["device_id"], node_id=data["node_id"], name=name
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
