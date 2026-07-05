"""BLE transport: find the device and run a connected Session."""

import asyncio
import hashlib
import logging

from bleak import BleakClient, BleakScanner
from bleak.backends.device import BLEDevice

from . import crypto
from .config import Credentials
from .const import (
    CHARACTERISTIC_NOTIFY,
    CHARACTERISTIC_WRITE,
    MANUFACTURER_DATA_ID,
    SERVICE_UUID,
)
from .protocol import Session

_LOGGER = logging.getLogger(__name__)


def _uuid_from_advertisement(adv) -> str | None:
    """Decrypt the device uuid from advertisement data, if present."""
    service_data = adv.service_data.get(SERVICE_UUID)
    mfr = adv.manufacturer_data.get(MANUFACTURER_DATA_ID)
    if not (
        service_data
        and len(service_data) > 1
        and service_data[0] == 0
        and mfr
        and len(mfr) > 6
    ):
        return None
    key = hashlib.md5(
        service_data[1:],  # nosemgrep
        usedforsecurity=False,
    ).digest()
    try:
        return crypto.aes_cbc_decrypt(key, key, mfr[6:]).decode()
    except (ValueError, UnicodeDecodeError):
        return None


async def find_device(creds: Credentials, timeout: float = 10.0) -> BLEDevice:
    """Scan for our device; match by decrypted uuid, else fall back to
    the only device advertising the Tuya service."""
    candidates: dict[str, BLEDevice] = {}
    found = asyncio.Event()
    target: list[BLEDevice] = []

    def on_adv(device: BLEDevice, adv) -> None:
        if (
            SERVICE_UUID not in (adv.service_uuids or [])
            and SERVICE_UUID not in adv.service_data
            and MANUFACTURER_DATA_ID not in adv.manufacturer_data
        ):
            return
        uuid = _uuid_from_advertisement(adv)
        _LOGGER.debug(
            "tuya adv from %s rssi=%s uuid=%s", device.address, adv.rssi, uuid
        )
        candidates[device.address] = device
        if uuid == creds.uuid:
            target.append(device)
            found.set()

    scanner = BleakScanner(on_adv, service_uuids=[SERVICE_UUID])
    async with scanner:
        try:
            await asyncio.wait_for(found.wait(), timeout)
        except asyncio.TimeoutError:
            pass
    if target:
        return target[0]
    if len(candidates) == 1:
        device = next(iter(candidates.values()))
        _LOGGER.warning("uuid not matched; using sole Tuya device %s", device.address)
        return device
    raise RuntimeError(
        f"device not found ({len(candidates)} Tuya devices seen). "
        "BLE allows one central: make sure the Tuya gateway is powered off "
        "or the device is unlinked from it, and the phone app is closed."
    )


async def connected_session(
    creds: Credentials, device: BLEDevice, timeout: float = 10.0
):
    """Connect and wire notifications; returns (client, session)."""
    client = BleakClient(device, timeout=timeout)
    await client.connect()
    try:

        async def send(chunk: bytes) -> None:
            _LOGGER.debug("write %s", chunk.hex())
            await client.write_gatt_char(CHARACTERISTIC_WRITE, chunk, response=False)

        session = Session(creds, send)

        def on_notify(_sender, data: bytearray) -> None:
            _LOGGER.debug("notify %s", bytes(data).hex())
            try:
                session.handle_notification(bytes(data))
            except Exception:
                _LOGGER.exception(
                    "failed to handle notification (CRC mismatch usually "
                    "means a stale local_key — re-pull device details from "
                    "the Tuya API Explorer and update config.toml)"
                )

        await client.start_notify(CHARACTERISTIC_NOTIFY, on_notify)
        return client, session
    except BaseException:
        await client.disconnect()
        raise
