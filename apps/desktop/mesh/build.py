"""Build and test SendShuttle Mesh with pinned EasyTier Go SDK fixes."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parent
MODULE = "github.com/easytier/easytier/easytier-go"
COMPILE_SHA256 = "b74d101291862d36157087ec1fdcf57bbc3c2ee0af19dc5395d0b33771dafa57"
SOURCES = {
    "udp.go": "a1cf7348bf988b81652f34416e306d2761f7846a9467c0836de6ed1cf68ae0f5",
    "listener.go": "38b3b20ba2f15e21290353b7edee135f81f376defa49832b51e58f25067f0221",
}


def patch_reactor(sdk):
    # StartUDPReceive and StartTCPAccept both checked waiter.ready after
    # unlocking, racing the worker's write. Snapshot it while holding mu.
    # A worker that makes a waiter ready later signals completion itself.
    for name, digest in SOURCES.items():
        path = sdk / "internal/reactor" / name
        data = path.read_bytes()
        if hashlib.sha256(data).hexdigest() != digest:
            raise SystemExit(f"EasyTier {name} changed. Review or retire the reactor fix before upgrading.")
        source = data.decode("utf-8").replace(
            "\tif startWorker {", "\tready := waiter.ready\n\tif startWorker {", 1
        ).replace("if waiter.ready {", "if ready {", 1)
        path.write_bytes(b"// Modified by SendShuttle on 2026-12-25: snapshot readiness under lock.\n"
                         + source.encode("utf-8"))


def use_darwin_interpreter(sdk):
    # A successful mprotect probe doesn't guarantee macOS will allow the
    # resulting code to execute. The first call can end in CODESIGNING 2.
    path = sdk / "internal/engine/compile.go"
    source = path.read_bytes()
    if hashlib.sha256(source).hexdigest() != COMPILE_SHA256:
        raise SystemExit("EasyTier compile.go changed. Review macOS interpreter selection before upgrading.")
    path.write_bytes(b"// Modified by SendShuttle on 2026-12-28: use the interpreter on macOS.\n"
                     + source.replace(b"wazero.NewRuntimeConfig()", b"wazero.NewRuntimeConfigInterpreter()"))


def main(command, *args):
    # Go disallows overlays in GOMODCACHE. Build a temporary copy with a
    # relative replace so build info never includes the user's temp path.
    if command == "build":
        if len(args) != 1:
            raise SystemExit("Usage: python build.py build OUTPUT")
        args = ["-trimpath", "-o", str(Path(args[0]).resolve()), "."]
    os.environ["GOWORK"] = "off"
    with tempfile.TemporaryDirectory(prefix="sendshuttle-mesh-") as directory:
        tmp = Path(directory)
        for path in (ROOT / "go.mod", ROOT / "go.sum", *ROOT.glob("*.go")):
            shutil.copyfile(path, tmp / path.name)
        info = json.loads(subprocess.check_output(["go", "mod", "download", "-json", MODULE], cwd=tmp))
        sdk = tmp / "easytier-go"
        shutil.copytree(info["Dir"], sdk, copy_function=shutil.copyfile)
        patch_reactor(sdk)
        ldflags = ["-s", "-w"] if command == "build" else []
        if subprocess.check_output(["go", "env", "GOOS"], cwd=tmp, text=True).strip() == "darwin":
            use_darwin_interpreter(sdk)
            ldflags += ["-X", "main.wasmRuntime=interpreter"]
        if ldflags and command != "vet":
            args = ["-ldflags=" + " ".join(ldflags), *args]
        subprocess.run(["go", "mod", "edit", f"-replace={MODULE}=./easytier-go"], cwd=tmp, check=True)
        return subprocess.call(["go", command, "-mod=readonly", *args], cwd=tmp)


if __name__ == "__main__":
    if len(sys.argv) < 2 or sys.argv[1] not in ("build", "test", "vet"):
        raise SystemExit("Usage: python build.py build OUTPUT | {test|vet} [go flags] [packages]")
    sys.exit(main(*sys.argv[1:]))
