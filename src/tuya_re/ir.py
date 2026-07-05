"""src/tuya_re/ir.py — Tuya IR codec and BLE learn/send orchestration."""

import asyncio
import base64
from struct import pack, unpack

from .const import DPType
from .protocol import Session

# Confirmed from the cloud thing-model for product xgahj3gjk3ftaejt (JMIR05):
#   DP 201 ir_send (string), DP 202 ir_study_code (raw).
# The study-mode *enter* value is NOT documented and is confirmed by `ir probe`.
DEFAULT_SEND_DP = 201
DEFAULT_LEARN_DP = 202
DEFAULT_STUDY_DP = 202
STUDY_ON = 1
STUDY_OFF = 0


def pulses_to_base64(pulses: list[int]) -> str:
    """Pack microsecond durations as little-endian u16 and base64-encode."""
    raw = bytearray()
    for p in pulses:
        if not 0 <= p <= 0xFFFF:
            raise ValueError(f"pulse {p} out of u16 range (0..65535)")
        raw += pack("<H", p)
    return base64.b64encode(bytes(raw)).decode()


def base64_to_pulses(data: str) -> list[int]:
    """Inverse of pulses_to_base64."""
    raw = base64.b64decode(data)
    if len(raw) % 2:
        raise ValueError("decoded IR data is not a whole number of u16 values")
    return [v for (v,) in (unpack("<H", raw[i : i + 2]) for i in range(0, len(raw), 2))]


def _as_base64(value) -> str:
    """A learned DP value is base64 text (STRING DP) or raw bytes (RAW DP)."""
    if isinstance(value, bytes):
        return base64.b64encode(value).decode()
    return str(value)


class IRBlaster:
    """IR learn/send over a connected Tuya BLE Session.

    Send/learn DP ids and types are confirmed for JMIR05 (201 string /
    202 raw). The study-mode enter/exit values are still a guess, exposed as
    constructor args because `ir probe` confirms them on real hardware.
    """

    def __init__(
        self,
        session: Session,
        *,
        send_dp: int = DEFAULT_SEND_DP,
        send_dp_type: DPType = DPType.STRING,
        learn_dp: int = DEFAULT_LEARN_DP,
        study_dp: int = DEFAULT_STUDY_DP,
        study_on=STUDY_ON,
        study_off=STUDY_OFF,
        study_dp_type: DPType = DPType.ENUM,
    ) -> None:
        self._s = session
        self._send_dp = send_dp
        self._send_dp_type = send_dp_type
        self._learn_dp = learn_dp
        self._study_dp = study_dp
        self._study_on = study_on
        self._study_off = study_off
        self._study_dp_type = study_dp_type

    async def send_ir(self, b64: str) -> None:
        """Transmit a base64 Tuya IR code via the send DP.

        The confirmed send DP (201) is STRING. If overridden to a byte-typed
        DP (RAW/BITMAP), the base64 text is carried as raw bytes.
        """
        value: str | bytes = b64
        if self._send_dp_type in (DPType.RAW, DPType.BITMAP):
            value = b64.encode()
        await self._s.set_dp(self._send_dp, self._send_dp_type, value)

    async def learn(self, timeout: float = 30.0, poll_interval: float = 0.2) -> str:
        """Enter study mode, return the first fresh learn-DP value reported
        (as a base64 string), and always exit study mode afterwards."""
        baseline = self._s.dps.get(self._learn_dp)
        await self._s.set_dp(self._study_dp, self._study_dp_type, self._study_on)
        loop = asyncio.get_running_loop()
        deadline = loop.time() + timeout
        try:
            while loop.time() < deadline:
                value = self._s.dps.get(self._learn_dp)
                if value is not None and value != baseline:
                    return _as_base64(value)
                await asyncio.sleep(poll_interval)
            raise TimeoutError(
                f"no IR code learned within {timeout}s "
                "(point the remote at the blaster and press a button)"
            )
        finally:
            await self._s.set_dp(self._study_dp, self._study_dp_type, self._study_off)
