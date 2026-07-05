"""Fingerbot control through a Tuya BLE gateway on the LAN (via tinytuya).

The gateway path complements the direct-BLE path: the Fingerbot is addressed
as a sub-device (cid = the wizard's node_id) of the gateway, and the
gateway's single local_key authorizes every sub-device behind it. All LAN
protocol work (AES, v3.3-v3.5 handshake, sub-device framing) is delegated to
tinytuya.
"""

import time

import tinytuya

from .config import GatewayConfig, GatewayFingerbot

DP_SWITCH = "1"  # bool: true = press
DP_MODE = "101"  # enum: 0 = click, 1 = switch, 2 = program
MODE_CLICK = 0


class GatewayError(RuntimeError):
    """A tinytuya call returned an error payload."""


def _check(result, action: str):
    if isinstance(result, dict) and result.get("Error"):
        raise GatewayError(f"{action} failed: {result}")
    return result


def open_gateway(cfg: GatewayConfig) -> tinytuya.Device:
    return tinytuya.Device(
        cfg.device_id,
        address=cfg.ip,
        local_key=cfg.local_key,
        version=float(cfg.version),
        persist=True,
    )


def sub_device(gw: tinytuya.Device, fb: GatewayFingerbot) -> tinytuya.Device:
    return tinytuya.Device(fb.device_id, cid=fb.node_id, parent=gw)


def click(dev, *, settle: float = 1.0, sleep=time.sleep) -> None:
    """Set click mode, wait for the gateway to relay it, then press.

    Some firmwares need a beat between the mode write and the press; the
    original PoC used 1 second and that is kept as the default.
    """
    _check(dev.set_value(DP_MODE, MODE_CLICK), "set click mode")
    sleep(settle)
    _check(dev.set_value(DP_SWITCH, True), "click")


def set_debug(enabled: bool = True) -> None:
    tinytuya.set_debug(enabled)
