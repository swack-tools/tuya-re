"""Async TCP session for controlling a Tuya WiFi switch over the LAN (v3.3/v3.4)."""

import asyncio
import hashlib
import hmac as _hmac
import logging
import struct
import time

from . import crypto, lan_protocol
from .const import TUYA_TCP_PORT, LanCommand
from .lan_protocol import LanFrameError

_log = logging.getLogger(__name__)

_SUPPORTED_VERSIONS = {"3.1", "3.2", "3.3", "3.4"}

# Fixed local nonce used in every v3.4 session-key negotiation.
_LOCAL_NONCE = b"0123456789abcdef"


async def _read_frame(reader: asyncio.StreamReader) -> bytes:
    """Read one complete 0x55AA frame from *reader*."""
    try:
        header = await reader.readexactly(16)
    except asyncio.IncompleteReadError as e:
        raise LanFrameError("connection closed while reading header") from e
    length = struct.unpack(">4I", header)[3]
    try:
        rest = await reader.readexactly(length)
    except asyncio.IncompleteReadError as e:
        raise LanFrameError("connection closed while reading body") from e
    return header + rest


class LanSwitch:
    """One Tuya LAN switch reachable at *host*:*port*."""

    def __init__(
        self,
        device_id: str,
        local_key: str,
        version: str,
        host: str,
        port: int = TUYA_TCP_PORT,
        timeout: float = 5.0,
    ) -> None:
        self.device_id = device_id
        self._key = local_key.encode()
        self.version = str(version)
        self.host = host
        self.port = port
        self.timeout = timeout
        self._seq = 0

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _now(self) -> str:
        return str(int(time.time()))

    def _next_seq(self) -> int:
        self._seq += 1
        return self._seq

    def _query_dict(self) -> dict:
        t = self._now()
        return {
            "gwId": self.device_id,
            "devId": self.device_id,
            "uid": self.device_id,
            "t": t,
        }

    def _control_request(self, dps: dict) -> tuple[LanCommand, dict]:
        """Pick the set command + payload for this protocol version.

        v3.4/3.5 devices require CONTROL_NEW with a nested ``data.dps`` payload
        (and an integer ``t``); v3.3 uses the legacy CONTROL with a flat ``dps``.
        """
        if self.version in ("3.4", "3.5"):
            return LanCommand.CONTROL_NEW, {
                "protocol": 5,
                "t": int(time.time()),
                "data": {"dps": dps},
            }
        return LanCommand.CONTROL, {
            "devId": self.device_id,
            "uid": self.device_id,
            "t": self._now(),
            "dps": dps,
        }

    async def _negotiate(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> tuple[bytes, bytes]:
        """Perform v3.4 session-key negotiation.

        Returns (aes_key, hmac_key) — both are the derived session key.
        """
        real_key = self._key

        # Step 2: send SESS_KEY_NEG_START
        start_body = crypto.aes_ecb_encrypt(real_key, _LOCAL_NONCE)
        writer.write(
            lan_protocol.pack_frame(
                self._next_seq(),
                LanCommand.SESS_KEY_NEG_START,
                start_body,
                hmac_key=real_key,
            )
        )
        await writer.drain()

        # Step 3: read SESS_KEY_NEG_RESP
        frame = await asyncio.wait_for(_read_frame(reader), self.timeout)
        msg = lan_protocol.unpack_frame(frame, hmac_key=real_key)
        dec = crypto.aes_ecb_decrypt(real_key, msg.payload)
        remote_nonce = dec[:16]

        # Optionally verify the HMAC of local_nonce that the device echoes back
        if len(dec) >= 48:
            expected_mac = _hmac.new(real_key, _LOCAL_NONCE, hashlib.sha256).digest()
            if not _hmac.compare_digest(dec[16:48], expected_mac):
                raise LanFrameError(
                    "v3.4 negotiation: local_nonce HMAC mismatch in RESP"
                )

        # Step 4: send SESS_KEY_NEG_FINISH
        finish_mac = _hmac.new(real_key, remote_nonce, hashlib.sha256).digest()
        finish_body = crypto.aes_ecb_encrypt(real_key, finish_mac)
        writer.write(
            lan_protocol.pack_frame(
                self._next_seq(),
                LanCommand.SESS_KEY_NEG_FINISH,
                finish_body,
                hmac_key=real_key,
            )
        )
        await writer.drain()

        # Step 5: derive session key
        session_key = lan_protocol.derive_session_key_v34(
            real_key, _LOCAL_NONCE, remote_nonce
        )
        return session_key, session_key

    async def _request(self, command: LanCommand, payload_dict: dict) -> dict:
        if self.version not in _SUPPORTED_VERSIONS:
            raise NotImplementedError(f"LAN protocol {self.version} not yet supported")

        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(self.host, self.port),
            self.timeout,
        )
        try:
            if self.version == "3.4":
                aes_key, hmac_key = await self._negotiate(reader, writer)
            else:
                aes_key, hmac_key = self._key, None

            body = lan_protocol.encode_command(
                aes_key, command, payload_dict, self.version
            )
            writer.write(
                lan_protocol.pack_frame(
                    self._next_seq(), command, body, hmac_key=hmac_key
                )
            )
            await writer.drain()

            frame = await asyncio.wait_for(_read_frame(reader), self.timeout)
            msg = lan_protocol.unpack_frame(frame, hmac_key=hmac_key)
            return lan_protocol.decode_payload(aes_key, msg.payload, self.version)
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except OSError:
                pass

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    async def status(self) -> bool:
        """Return the current on/off state of the switch (DP 1)."""
        r = await self._request(LanCommand.DP_QUERY, self._query_dict())
        return bool(r["dps"]["1"])

    async def turn_on(self) -> None:
        """Turn the switch on."""
        await self._set({"1": True})

    async def turn_off(self) -> None:
        """Turn the switch off."""
        await self._set({"1": False})

    async def _set(self, dps: dict) -> None:
        command, payload = self._control_request(dps)
        await self._request(command, payload)

    async def toggle(self) -> None:
        """Toggle the switch: read current state, then invert it."""
        cur = await self.status()
        if cur:
            await self.turn_off()
        else:
            await self.turn_on()
