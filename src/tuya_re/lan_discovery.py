"""Tuya LAN UDP discovery: find a device's LAN ip + protocol version."""

import asyncio
import hashlib
import json
import logging
import socket

from . import crypto, lan_protocol
from .const import UDP_KEY_SEED, UDP_PORTS

_LOGGER = logging.getLogger(__name__)
UDP_KEY = hashlib.md5(
    UDP_KEY_SEED,  # nosemgrep
    usedforsecurity=False,
).digest()


def decode_broadcast_payload(payload: bytes) -> dict:
    """Decode a broadcast JSON payload, decrypting with the global UDP key
    unless it is already plaintext JSON."""
    if payload.lstrip().startswith(b"{"):
        return json.loads(payload)
    return json.loads(crypto.aes_ecb_decrypt(UDP_KEY, payload))


def decode_broadcast(datagram: bytes) -> dict:
    """Decode a full UDP datagram (a 0x55AA frame, or raw payload)."""
    try:
        msg = lan_protocol.unpack_frame(datagram)
        payload = msg.payload
    except lan_protocol.LanFrameError:
        payload = datagram
    return decode_broadcast_payload(payload)


async def discover(
    device_id: str, timeout: float = 10.0, ports=UDP_PORTS
) -> tuple[str, str]:
    """Listen for the device's broadcast; return (ip, version_string).

    Raises TimeoutError if the device isn't seen within `timeout`."""
    loop = asyncio.get_running_loop()
    found: asyncio.Future = loop.create_future()

    class _Proto(asyncio.DatagramProtocol):
        def datagram_received(self, data, addr):
            if found.done():
                return
            try:
                info = decode_broadcast(data)
            except (ValueError, UnicodeDecodeError, lan_protocol.LanFrameError):
                return  # ignore foreign/garbage datagrams
            if info.get("gwId") == device_id and not found.done():
                ip = info.get("ip")
                version = str(info.get("version", "3.3"))
                found.set_result((ip, version))

    transports = []
    for port in ports:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)  # nosemgrep
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
        except (AttributeError, OSError):
            pass
        # must listen on all interfaces to catch the device's LAN broadcast
        sock.bind(("0.0.0.0", port))  # nosec B104 # nosemgrep
        transport, _ = await loop.create_datagram_endpoint(_Proto, sock=sock)
        transports.append(transport)
    try:
        return await asyncio.wait_for(found, timeout)
    except TimeoutError:
        raise TimeoutError(
            f"device {device_id} not seen on UDP {ports} within {timeout}s; "
            "is it powered on and on this LAN? You can set a static ip in "
            "config.toml to skip discovery."
        ) from None
    finally:
        for t in transports:
            t.close()
