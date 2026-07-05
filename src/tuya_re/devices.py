"""Per-product datapoint maps.

mknd4lci values come from ha_tuya_ble PR #89 (author owns a BS-FB-V3.1).
'click' is the DP the official push-button toggles; for szjqr devices it
is the same DP as switch, for mknd4lci it is a dedicated DP 108.
"""

from dataclasses import dataclass


@dataclass(frozen=True)
class FingerbotDPs:
    switch: int
    mode: int  # enum: 0=click, 1=switch, 2=program
    down_position: int
    hold_time: int
    reverse: int
    up_position: int
    click: int


_MKND4LCI = FingerbotDPs(
    switch=1,
    mode=101,
    down_position=102,
    hold_time=103,
    reverse=104,
    up_position=106,
    click=108,
)

_SZJQR_FINGERBOT = FingerbotDPs(
    switch=2, mode=8, down_position=9, hold_time=10, reverse=11, up_position=15, click=2
)

_DP_MAPS: dict[str, FingerbotDPs] = {
    "mknd4lci": _MKND4LCI,
    # original Fingerbot + Plus (category szjqr), same control DPs
    **dict.fromkeys(
        [
            "ltak7e1p",
            "y6kttvd6",
            "yrnk7mnn",
            "nvr2rocq",
            "bnt7wajf",
            "rvdceqjh",
            "5xhbk964",
            "blliqpsj",
            "ndvkgsrm",
            "yiihr7zh",
            "neq16kgd",
        ],
        _SZJQR_FINGERBOT,
    ),
}


def dp_map_for(product_id: str) -> FingerbotDPs:
    try:
        return _DP_MAPS[product_id]
    except KeyError:
        raise ValueError(
            f"unknown product_id {product_id!r}; known: {sorted(_DP_MAPS)}"
        ) from None
