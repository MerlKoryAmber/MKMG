"""Spam model settings (stage 7, ADR-0015; web management, ADR-0018)."""

from __future__ import annotations

from gw.settings import validators as v
from gw.settings.registry import SettingDef


def _abs_path(value: str) -> str | None:
    if not value.startswith("/") or ".." in value.split("/") or any(c in value for c in "\n\r\0"):
        return "expected an absolute path"
    return None


MODEL_DEFS = [
    SettingDef(
        key="model.shadow",
        label="Spam model",
        hint="On: the gateway computes the model's opinion for every message and records it (message card, "
        "X-MKMG-Model header, the comparison on the Model tab). By itself it never changes what happens to a "
        "message.",
        type=str,
        default="off",
        choices=("on", "off"),
    ),
    SettingDef(
        key="model.influence",
        label="The model may influence mail",
        hint="On: rules can use the What object \"Model probability at least\". Off: that object never "
        "matches. The model acts only through rules you turn on; a broken model never matches.",
        type=str,
        default="off",
        choices=("on", "off"),
    ),
    SettingDef(
        key="model.train_schedule",
        label="Train automatically",
        hint="Daily: a new candidate model is trained every night from the labels (with the quarantine "
        "maintenance). It is used only after Apply, or by itself if automatic use is on.",
        type=str,
        default="off",
        choices=("off", "daily"),
    ),
    SettingDef(
        key="model.min_labels",
        label="Labels needed for training",
        hint="Fewer labels: no model, only the numbers. Both spam and not-spam labels are needed.",
        type=int,
        default=50,
        min=20,
        max=1000000,
        unit="labels",
    ),
    SettingDef(
        key="model.auto_apply",
        label="Use a new model automatically",
        hint="On: a trained candidate replaces the model in use when its false positives on the latest "
        "labels are within the limit below and not worse than the model in use. Off: only the Apply button.",
        type=str,
        default="off",
        choices=("on", "off"),
    ),
    SettingDef(
        key="model.auto_apply_max_fp_percent",
        label="False positives allowed for automatic use",
        hint="Share of not-spam messages the candidate marks as spam on the latest 20 % of labels.",
        type=float,
        default=1.0,
        min=0.0,
        max=100.0,
        unit="%",
    ),
    SettingDef(
        key="model.path",
        label="Model file",
        hint="Where the model in use is kept; the candidate and the previous model lie next to it.",
        type=str,
        default="/var/lib/mkmg/model/model.json",
        validate=_abs_path,
    ),
    SettingDef(
        key="learn.enabled",
        label="Learning port",
        hint="On: messages sent to this port from the allowed networks become spam labels for the model. "
        "They are never delivered; only their check results are kept, not the text. A message forwarded as "
        "an attachment is taken from the attachment.",
        type=str,
        default="off",
        choices=("on", "off"),
    ),
    SettingDef(
        key="learn.port",
        label="Port for spam samples",
        hint="TCP port of the learning port. It is opened in the firewall when the learning port is on.",
        type=int,
        default=2525,
        min=1024,
        max=65535,
    ),
    SettingDef(
        key="learn.networks",
        label="Who may send spam samples",
        hint="Networks or addresses allowed to send to the learning port, one per row. Empty: nobody.",
        type=str,
        default="",
        validate=v.network_list,
    ),
    SettingDef(
        key="learn.networks.comments",
        label="Comments of learning port networks",
        hint="Comment column of the list in the console; edited together with its entries.",
        type=str,
        default="",
        validate=v.comments,
    ),
]
