"""Private, local bearer credentials for separately accountable operator capabilities."""
from __future__ import annotations

from dataclasses import dataclass
import fcntl
from hashlib import sha256
from hmac import compare_digest
import json
import os
from pathlib import Path
import re
from secrets import token_urlsafe
import stat
from tempfile import NamedTemporaryFile

ROLES = ("viewer", "analyst", "approver")
MAX_OPERATORS = 64
IDENTIFIER = re.compile(r"[a-z][a-z0-9_-]{0,31}")


@dataclass(frozen=True, slots=True)
class Operator:
    identity: str
    role: str

    @property
    def actor(self) -> str:
        return f"operator:{self.identity}"


class OperatorDirectory:
    def __init__(self, path: Path):
        self.path = path

    @staticmethod
    def fingerprint(token: str) -> str:
        return sha256(token.encode("ascii")).hexdigest()

    def load(self) -> dict:
        fd = os.open(self.path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(stream.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                    or info.st_mode & 0o077 or info.st_size > 16_384):
                raise ValueError("operator registry requires an owner-only regular file")
            rows = json.loads(stream.read(16_385))
        if not isinstance(rows, dict) or len(rows) > MAX_OPERATORS:
            raise ValueError("invalid operator registry")
        seen = set()
        for identity, credential in rows.items():
            if (not IDENTIFIER.fullmatch(identity) or not isinstance(credential, dict)
                    or set(credential) != {"role", "digest"} or credential["role"] not in ROLES):
                raise ValueError("invalid operator registry")
            digest = credential["digest"]
            if digest is not None:
                if not isinstance(digest, str) or not re.fullmatch(r"[a-f0-9]{64}", digest) or digest in seen:
                    raise ValueError("invalid operator credential")
                seen.add(digest)
        return rows

    def authenticate(self, token: str) -> Operator | None:
        if not re.fullmatch(r"[A-Za-z0-9_-]{43}", token):
            return None
        fingerprint = self.fingerprint(token)
        authenticated = None
        for identity, credential in self.load().items():
            if compare_digest(fingerprint, credential["digest"] or "0" * 64) and credential["digest"]:
                authenticated = Operator(identity, credential["role"])
        return authenticated

    def change(self, action: str, identity: str, role: str | None = None) -> str | None:
        if not IDENTIFIER.fullmatch(identity):
            raise ValueError("operator ID must be 1–32 lowercase letters, digits, underscores or hyphens")
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        directory = self.path.parent.lstat()
        if not stat.S_ISDIR(directory.st_mode) or directory.st_uid != os.getuid() or directory.st_mode & 0o077:
            raise ValueError("operator directory must be private and owned by the current user")
        lock = self.path.with_name(self.path.name + ".lock")
        with os.fdopen(os.open(lock, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600), "rb") as guard:
            if not stat.S_ISREG(os.fstat(guard.fileno()).st_mode):
                raise ValueError("invalid operator registry lock")
            fcntl.flock(guard, fcntl.LOCK_EX)
            try:
                rows = self.load()
            except FileNotFoundError:
                rows = {}
            current = rows.get(identity)
            if action == "create":
                if current is not None or len(rows) >= MAX_OPERATORS or role not in ROLES:
                    raise ValueError("operator ID unavailable, registry full, or invalid capability")
                rows[identity] = {"role": role, "digest": None}
            elif not current or current["digest"] is None or action not in ("rotate", "revoke"):
                raise ValueError("operator is unavailable")
            token = None if action == "revoke" else token_urlsafe(32)
            rows[identity]["digest"] = self.fingerprint(token) if token else None
            name = None
            try:
                with NamedTemporaryFile(mode="w", dir=self.path.parent, prefix=".operators-", delete=False) as stream:
                    name = stream.name
                    json.dump(rows, stream, sort_keys=True)
                    stream.flush()
                    os.fsync(stream.fileno())
                os.replace(name, self.path)
            finally:
                if name:
                    Path(name).unlink(missing_ok=True)
            return token
