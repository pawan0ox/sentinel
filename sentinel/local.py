"""Owner-operated, loopback-only deployment with separate operator credentials."""
from __future__ import annotations

import argparse
from contextlib import asynccontextmanager, contextmanager
import fcntl
import os
from pathlib import Path
import socket
import stat
import sys

from .api.app import DASHBOARD_DIST, create_app
from .api.operators import OperatorDirectory, ROLES
from .config import load_config
from .runtime import SentinelRuntime

ROOT = Path(__file__).resolve().parents[1]


def private_directory(path: Path) -> None:
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise ValueError("state directory must be an owner-only directory")


def check_database(path: Path) -> None:
    for member in (path, Path(f"{path}-wal"), Path(f"{path}-shm")):
        try:
            info = member.lstat()
        except FileNotFoundError:
            continue
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise ValueError("database and sidecars must be owner-only regular files")


@contextmanager
def exclusive_runtime(path: Path):
    fd = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    with os.fdopen(fd, "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise ValueError("invalid runtime lock")
        try:
            fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise ValueError("another Sentinel runtime uses this state directory") from None
        yield


def serve(args, directory: Path, operators: OperatorDirectory) -> int:
    import uvicorn
    from starlette.concurrency import run_in_threadpool

    if not any(row["digest"] for row in operators.load().values()):
        raise ValueError("create an active operator before startup")
    settings = load_config(args.config)
    if settings.api.host != "127.0.0.1" or settings.policy.enforcement.mode != "audit":
        raise ValueError("local deployment requires loopback and audit mode")
    if args.synthetic and not settings.policy.evidence.enabled:
        raise ValueError("synthetic demonstration requires the evidence-aware profile")
    if not (DASHBOARD_DIST / "index.html").is_file() or not (DASHBOARD_DIST / "assets").is_dir():
        raise ValueError("dashboard build missing. Run npm ci and npm run build in dashboard")
    database = directory / ("synthetic.db" if args.synthetic else "sentinel.db")
    with exclusive_runtime(directory / ".runtime.lock"), socket.socket() as listener:
        check_database(database)
        if args.synthetic and database.exists():
            raise ValueError("synthetic replay requires a fresh state directory")
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(("127.0.0.1", args.port if args.port is not None else settings.api.port))
        listener.listen(32)
        settings.storage.path = str(database)
        runtime = SentinelRuntime(settings, collectors=[] if args.synthetic else None)
        if args.synthetic:
            from scripts.phase6.demo import seed
            seed(runtime)
        app = create_app(runtime.storage, runtime, operators=operators,
                         session="synthetic" if args.synthetic else "live audit")
        shutdown_failed = False

        @asynccontextmanager
        async def lifespan(_app):
            nonlocal shutdown_failed
            try:
                if not args.synthetic:
                    await run_in_threadpool(runtime.start)
                print(f"Sentinel {('synthetic' if args.synthetic else 'live audit')} on http://127.0.0.1:{listener.getsockname()[1]}/",
                      flush=True)
                yield
            finally:
                if not args.synthetic:
                    shutdown_failed = not await run_in_threadpool(runtime.stop)
                runtime.storage.close()
                print("Sentinel stopped" if not shutdown_failed else "Sentinel shutdown incomplete", flush=True)

        app.router.lifespan_context = lifespan
        server = uvicorn.Server(uvicorn.Config(app, log_level="warning", access_log=False, proxy_headers=False,
                                               limit_concurrency=32, timeout_keep_alive=5,
                                               timeout_graceful_shutdown=12))
        server.run(sockets=[listener])
        return 0 if server.started and not shutdown_failed else 1


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data-dir", type=Path, default=Path.home() / ".local/share/sentinel-local")
    commands = parser.add_subparsers(dest="command", required=True)
    for action in ("create", "rotate", "revoke"):
        operator = commands.add_parser(action)
        operator.add_argument("identity")
        if action == "create":
            operator.add_argument("role", choices=ROLES)
    launch = commands.add_parser("serve")
    launch.add_argument("--config", type=Path, default=ROOT / "config/phase6-local.yaml")
    launch.add_argument("--port", type=int)
    launch.add_argument("--synthetic", action="store_true")
    args = parser.parse_args(argv)
    os.umask(0o077)
    try:
        directory = args.data_dir.expanduser().absolute()
        private_directory(directory)
        operators = OperatorDirectory(directory / "operators.json")
        if args.command == "serve":
            if args.port is not None and not 0 <= args.port <= 65535:
                raise ValueError("port must be between 0 and 65535")
            return serve(args, directory, operators)
        credential = operators.change(args.command, args.identity, getattr(args, "role", None))
        if credential:
            print(credential)
        return 0
    except (OSError, ValueError) as exc:
        print(f"Sentinel startup/administration failed: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
