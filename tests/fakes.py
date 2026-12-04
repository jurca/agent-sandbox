from __future__ import annotations

import json
import subprocess
from collections.abc import Callable, Mapping

from agent_sandbox.engine import Engine, EngineError, labels_of, parse_inspected

Handler = Callable[[tuple[str, ...]], "subprocess.CompletedProcess[str] | str | int | None"]


class FakeEngine(Engine):
    """Records engine invocations; `objects` answers `inspect`, `handlers` script the rest.

    `objects` hold what the engine would print, unchecked: `inspect` parses it like real output.
    """

    def __init__(self, kind: str = "docker", *, rootless: bool = True) -> None:
        super().__init__(kind, rootless=rootless)
        self.calls: list[tuple[str, ...]] = []
        self.objects: dict[tuple[str, str], dict[str, object]] = {}
        self.handlers: list[tuple[tuple[str, ...], Handler]] = []
        self.files: dict[tuple[str, str], str] = {}  # (container, path) -> content
        self.copies: list[tuple[str, list[str]]] = []  # (container, names) per copy_in
        self.modes: dict[tuple[str, str], int] = {}  # (container, path) -> mode

    def copy_in(
        self,
        container: str,
        directory: str,
        files: Mapping[str, str],
        *,
        uid: int,
        gid: int,
        mode: int = 0o600,
    ) -> None:
        self.calls.append(("cp", container, *files))
        self.copies.append((container, list(files)))
        for name, text in files.items():
            self.files[(container, f"{directory}/{name}")] = text
            self.modes[(container, f"{directory}/{name}")] = mode

    def read_file(self, container: str, path: str) -> bytes | None:
        self.calls.append(("cp", f"{container}:{path}", "-"))
        text = self.files.get((container, path))
        return None if text is None else text.encode()

    def on(self, prefix: tuple[str, ...], handler: Handler) -> None:
        self.handlers.append((prefix, handler))

    def add(
        self,
        kind: str,
        name: str,
        labels: dict[str, str],
        *,
        env: list[str] | None = None,
        **extra: object,
    ) -> None:
        """`env` is a container's or image's Config.Env, `extra` more top-level fields."""
        info: dict[str, object] = {"Name": name, **extra}
        if kind in ("container", "image"):
            config: dict[str, object] = {"Labels": labels}
            if env is not None:
                config["Env"] = env
            info["Config"] = config
        else:
            info["Labels"] = labels
        self.objects[(kind, name)] = info

    def run(
        self,
        *args: str,
        check: bool = True,
        capture: bool = True,
        input: str | None = None,
    ) -> subprocess.CompletedProcess[str]:
        self.calls.append(args)
        result = self._answer(args)
        if check and result.returncode != 0:
            raise EngineError(f"fake {' '.join(args[:3])} failed: {result.stderr}")
        return result

    def _answer(self, args: tuple[str, ...]) -> subprocess.CompletedProcess[str]:
        for prefix, handler in reversed(self.handlers):
            if args[: len(prefix)] == prefix:
                value = handler(args)
                if isinstance(value, subprocess.CompletedProcess):
                    return value
                if isinstance(value, int):
                    return done(args, "", value)
                return done(args, value or "")
        if len(args) >= 3 and args[1] == "inspect" and args[0] in (
            "container", "network", "volume", "image"
        ):  # fmt: skip
            info = self.objects.get((args[0], args[-1]))
            if info is None:
                return done(args, "", 1)
            return done(args, json.dumps([info]))
        if args[:1] == ("ps",) or args[1:2] == ("ls",):
            kind = "container" if args[0] == "ps" else args[0]
            label = args[args.index("--filter") + 1].removeprefix("label=")
            key, _, value = label.partition("=")
            names = [
                name
                for (k, name), info in self.objects.items()
                if k == kind and _labels(k, info).get(key) == value
            ]
            return done(args, "".join(f"{n}\n" for n in names))
        if args[:1] == ("rm",) or args[1:2] == ("rm",):
            kind = "container" if args[0] == "rm" else args[0]
            self.objects.pop((kind, args[-1]), None)
        return done(args, "")


def _labels(kind: str, info: dict[str, object]) -> dict[str, str]:
    return labels_of(kind, parse_inspected(info))


def done(args: tuple[str, ...], stdout: str, code: int = 0) -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess(list(args), code, stdout, "" if code == 0 else "boom")
