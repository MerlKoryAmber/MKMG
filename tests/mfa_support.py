"""MK 2FA as its contract describes it, without a network: requests, statuses, idempotency."""

from __future__ import annotations

from gw.mfa import MfaError


class FakeMfa:
    def __init__(self, first: str = "pending_push") -> None:
        self.first, self.items, self.calls, self.answers = first, {}, [], {}
        self.fail: list = []  # answers or errors given instead of the real ones, first to last
        self.lose = 0  # answers lost on the way back: the request itself is carried out
        self.code, self.tries, self.name = "123456", 3, None

    @property
    def last(self) -> dict:
        return list(self.items.values())[-1]

    def __call__(self, cfg, method, path, body=None, key=""):
        self.calls.append((method, path, body, key))
        if self.fail:
            got = self.fail.pop(0)
            if isinstance(got, Exception):
                raise got
            return got
        if key and key in self.answers:
            return self.answers[key]
        out = self._do(method, path.split("/")[2:], body or {})
        if key:
            self.answers[key] = out
        if self.lose:
            self.lose -= 1
            raise MfaError("down", "timeout")
        return out

    def _do(self, method, parts, body):
        if method == "POST" and not parts:
            cid = f"cid-{len(self.items)}"
            self.items[cid] = {"id": cid, "status": self.first, "tries": self.tries, **body}
            return 201, {"challenge_id": cid, "status": self.first, "poll_after_ms": 2000}, 0
        it = self.items.get(parts[0])
        if it is None:
            return 404, {"error": {"code": "not_found"}}, 0
        what = parts[1] if len(parts) > 1 else ""
        if not what:
            code = 410 if it["status"] == "expired" else 200
            return code, {"challenge_id": it["id"], "status": it["status"], "context": it["context"]}, 0
        if what == "cancel":
            it["status"] = "cancelled"
            return 200, {"status": "cancelled"}, 0
        if what == "verify":
            if it["status"] != "pending_code":
                return 409, {"error": {"code": "conflict"}, "status": it["status"]}, 0
            if body["code"] == self.code:
                it["status"] = "approved"
                return 200, {"status": "approved"}, 0
            it["tries"] -= 1
            it["status"] = "pending_code" if it["tries"] else "denied"
            return 422, {"error": {"code": "invalid_code"}, "status": it["status"]}, 0
        if it["status"] != "approved":
            return 409, {"error": {"code": "already_consumed"}, "status": it["status"]}, 0
        if body["context"] != it["context"]:
            return 409, {"error": {"code": "context_mismatch"}}, 0
        it["status"] = "consumed"
        return 200, {"status": "consumed", "username": self.name or it["username"], "context": it["context"]}, 0
