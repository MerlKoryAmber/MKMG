"""A firewalld for the tests."""

from __future__ import annotations


class Firewalld:
    """firewalld as far as we use it: runtime and permanent ports."""

    def __init__(self, *opened, fail=()):
        self.now, self.kept, self.calls, self.fail = set(opened), set(opened), [], fail

    def __call__(self, cmd, **_):
        self.calls.append(cmd)
        line, rc = " ".join(cmd), 0
        if any(f in line for f in self.fail):
            rc = 1
        elif "-port=" in line:
            verb, port = cmd[-1].lstrip("-").split("-port=")
            ports = self.kept if "--permanent" in cmd else self.now
            if verb == "query":
                rc = 0 if port in ports else 1
            else:
                (ports.add if verb == "add" else ports.discard)(port)
        return type("R", (), {"returncode": rc, "stdout": "", "stderr": ""})()
