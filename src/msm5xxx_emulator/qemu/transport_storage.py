from __future__ import annotations

import os
from pathlib import Path
from . import transport


class TransportStorage:
    def _prepare_native_nand(self, profile: dict, temporary: Path,
                             state_dir: Path | None, primary: Path,
                             firmware: Path, secondary: Path,
                             upper: Path | None) -> list[str]:
        state = (state_dir / "native-nand.json" if state_dir is not None else
                 primary.with_name(primary.name + ".native-nand.json"))
        state = state.expanduser().resolve()
        inputs = {path.resolve() for path in (firmware, primary, secondary, upper)
                  if path is not None}
        supplied = getattr(self.config, "nand_image", None)
        if supplied:
            inputs.add(Path(supplied).expanduser().resolve())
        if state.resolve() in inputs or transport.lock_path(state) in inputs:
            raise ValueError("timed NAND state path collides with an input")
        self._native_nand_close_guard = transport.threading.Lock()
        lock = transport.exclusive_path_lock(state)
        lock.__enter__()
        self._native_nand_lock = lock
        if supplied:
            with Path(supplied).expanduser().open("rb") as source:
                supplied_size = os.fstat(source.fileno()).st_size
                seed = source.read(transport.native_nand_state.RAW_BYTES + 1)
                if len(seed) != supplied_size:
                    raise ValueError("timed NAND input size changed or exceeds capacity")
            capacity = transport.native_nand_state.RAW_BYTES
            page = self.config.nand_page_size + self.config.nand_spare_size
            if not 0 < len(seed) <= capacity or len(seed) % page:
                raise ValueError("timed NAND requires complete main/OOB pages within capacity")
            self.native_nand_status = "supplied-full-raw"
            if len(seed) < capacity:
                self.native_nand_status = "supplied-partial-raw"
                self.config.detection_notes.append(
                    f"missing NAND main/OOB rows [{len(seed) // page}, {capacity // page}) start erased")
                seed = seed.ljust(capacity, b"\xff")
        else:
            seed = b"\xff" * transport.native_nand_state.RAW_BYTES
            self.native_nand_status = "virtual-erased"
        self._native_nand_seed_sha = transport.hashlib.sha256(seed).hexdigest()
        self._native_nand_firmware_sha = self.config.firmware_sha256
        restored = transport.native_nand_state.load_state(
            state, self._native_nand_firmware_sha, self._native_nand_seed_sha)
        if restored is not None:
            seed = restored
            self.native_nand_status = "qualified-state-restored"
        self._native_nand_state_path = state
        self._native_nand_working = temporary / "nand-working.raw"
        self._native_nand_working.write_bytes(seed)
        self._native_nand_listener = transport.loopback_listener()
        host, port = self._native_nand_listener.getsockname()
        self.config.detection_notes.append(
            "QEMU temporary timed x16 NAND enabled: " + self.native_nand_status
            + "; original resources and physical timing remain unverified")
        return ["-chardev", f"socket,id=nandqmp,host={host},port={port},"
                "server=off,nodelay=on", "-mon", "chardev=nandqmp,mode=control"]

    def _native_nand_receive(self) -> dict:
        line = self._native_nand_reader.readline(65537)
        if not line or len(line) > 65536 or not line.endswith(b"\n"):
            raise ValueError("invalid timed NAND monitor response")
        response = transport.json.loads(line)
        if type(response) is not dict:
            raise ValueError("invalid timed NAND monitor object")
        return response

    def _native_nand_command(self, command: str, arguments: dict | None = None):
        self._native_nand_id += 1
        request = {"execute": command, "id": self._native_nand_id}
        if arguments is not None:
            request["arguments"] = arguments
        self._native_nand_socket.sendall((transport.json.dumps(request) + "\n").encode())
        for _ in range(32):
            response = self._native_nand_receive()
            if (type(response.get("id")) is int
                    and response["id"] == self._native_nand_id):
                if "error" in response or "return" not in response:
                    raise RuntimeError("timed NAND monitor command rejected")
                return response["return"]
        raise RuntimeError("timed NAND monitor response limit")

    def _connect_native_nand_monitor(self) -> None:
        self._native_nand_socket = self._accept_qemu(
            self._native_nand_listener, "timed NAND monitor")
        self._native_nand_listener.close()
        self._native_nand_listener = None
        self._native_nand_socket.settimeout(2)
        self._native_nand_reader = self._native_nand_socket.makefile("rb")
        if "QMP" not in self._native_nand_receive():
            raise ValueError("timed NAND monitor greeting missing")
        self._native_nand_command("qmp_capabilities")

    def _discard_native_nand(self) -> None:
        for name in ("_native_nand_reader", "_native_nand_socket",
                     "_native_nand_listener"):
            channel = getattr(self, name, None)
            if channel is not None:
                channel.close()
                setattr(self, name, None)
        lock = getattr(self, "_native_nand_lock", None)
        if lock is not None:
            self._native_nand_lock = None
            lock.__exit__(None, None, None)

    def _finish_native_nand(self) -> None:
        guard = getattr(self, "_native_nand_close_guard", None)
        if guard is None:
            return
        with guard:
            if self._native_nand_lock is None:
                return
            try:
                if self.process.poll() is not None:
                    raise RuntimeError("native process exited before qualification")
                if self._native_nand_reader is None:
                    self._connect_native_nand_monitor()
                self._native_nand_command("stop")
                status = self._native_nand_command("query-status")
                if type(status) is not dict or status.get("running") is not False:
                    raise RuntimeError("native process did not stop")
                snapshot = transport.json.loads(self._native_nand_command("qom-get", {
                    "path": "/machine", "property": "experimental-small-page-nand-state"}))
                if (type(snapshot) is not dict
                        or any(type(snapshot.get(key)) is not int or snapshot[key] != 1
                               for key in ("enabled", "initialized", "trusted", "safe_to_save"))
                        or type(snapshot.get("pending")) is not int
                        or snapshot["pending"] not in (0, 1, 4)
                        or type(snapshot.get("generation")) is not int
                        or not 0 <= snapshot["generation"] < 1 << 64
                        or type(snapshot.get("persisted")) is not int
                        or snapshot["generation"] != snapshot["persisted"]):
                    raise RuntimeError("native NAND session is unqualified")
                self._native_nand_command("quit")
                if self.process.wait(2) != 0:
                    raise RuntimeError("native process did not close cleanly")
                with self._native_nand_working.open("rb") as source:
                    raw = source.read(transport.native_nand_state.RAW_BYTES + 1)
                transport.native_nand_state.save_state(
                    self._native_nand_state_path, raw,
                    self._native_nand_firmware_sha, self._native_nand_seed_sha)
                self.native_nand_status = "qualified-state-saved"
            except (OSError, ValueError, TypeError, RuntimeError,
                    transport.subprocess.TimeoutExpired) as error:
                self.native_nand_status = "discarded: " + str(error)
                self.config.detection_notes.append(
                    "QEMU timed NAND close/save incomplete; "
                    "last atomic state record remains authoritative: " + str(error))
            finally:
                self._discard_native_nand()
