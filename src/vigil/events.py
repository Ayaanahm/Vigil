"""The one event type every parser produces and every detector reads."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime

SUCCESS = "success"
FAILURE = "failure"
INVALID_USER = "invalid_user"  # sshd "Invalid user X from IP": the name doesn't exist on the host


@dataclass(slots=True)
class LoginEvent:
    ts: datetime          # timezone-aware, UTC
    user: str
    ip: str
    outcome: str          # SUCCESS, FAILURE or INVALID_USER
    source: str = "ssh"   # "ssh" or the name of the app that wrote a JSON log
    method: str = ""      # password, publickey, keyboard-interactive, sso, ...
    valid_user: bool = True
    device: str = ""      # user agent or device id, when the log has one
    host: str = ""        # the machine or app that was logged in to
    line: int = 0         # line number in the input, for evidence
    raw: str = ""         # the original line, for evidence

    @property
    def is_success(self) -> bool:
        return self.outcome == SUCCESS

    @property
    def is_failure(self) -> bool:
        return self.outcome == FAILURE
