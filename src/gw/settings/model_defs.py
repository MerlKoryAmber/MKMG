"""Shadow model settings (stage 7, ADR-0015)."""

from __future__ import annotations

from gw.settings.registry import SettingDef


def _abs_path(value: str) -> str | None:
    if not value.startswith("/") or ".." in value.split("/") or any(c in value for c in "\n\r\0"):
        return "expected an absolute path"
    return None


MODEL_DEFS = [
    SettingDef(
        key="model.shadow",
        label="Spam model in shadow mode",
        hint="On: the gateway computes the model's opinion for every message and records it (verdict and the "
        "X-MKMG-Model header). It never changes what happens to a message. Train the model first: mkmg model "
        "train.",
        type=str,
        default="off",
        choices=("on", "off"),
    ),
    SettingDef(
        key="model.path",
        label="Model file",
        hint="Where mkmg model train writes the model and the filter reads it.",
        type=str,
        default="/var/lib/mkmg/model/model.json",
        validate=_abs_path,
    ),
]
