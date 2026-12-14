from __future__ import annotations

from pathlib import Path
import socket
import threading

from .gdb_remote import Remote


class TransportDiagnostics:
    def tasks(self) -> list[dict]:
        """Return a coherent task/timer snapshot for an admitted code family."""
        if self._rex_tasks is None or self._network_monitor is None or self.process.poll() is not None:
            return []
        from .rex_tasks import inspect_tasks
        registers = ((self._rex_tasks['tick_register'], 4),) if 'tick_register' in self._rex_tasks else ()
        with self._cpu_control_lock:
            return self._network_monitor.read_stopped(
                lambda read: inspect_tasks(self._rex_tasks, read),
                Path(self.temporary.name), registers)

    def task_stall_diagnostic(self) -> str:
        from .rex_tasks import task_stall_line
        if self._rex_tasks is None:
            return "REX tasks: unsupported code signature"
        try:
            return task_stall_line(self.tasks())
        except (OSError, ValueError, RuntimeError) as error:
            return f"REX tasks: snapshot unavailable: {error}"

    def uis_idle_snapshot(self) -> dict[str, int | str | None]:
        """Return read-only exact UI-idle observation state."""
        with self._uis_idle_lock:
            addresses = self._uis_idle_addresses
            return {
                "status": self._uis_idle_status,
                "entry_address": addresses[0] if addresses else None,
                "body_address": addresses[1] if addresses else None,
                "entry_instructions": self._uis_idle_entry_instructions,
                "body_instructions": self._uis_idle_body_instructions,
            }

    def _set_uis_idle_status(
            self, status: str, entry: int | None = None,
            body: int | None = None,
    ) -> None:
        with self._uis_idle_lock:
            self._uis_idle_status = status
            if entry is not None:
                self._uis_idle_entry_instructions = entry
            if body is not None:
                self._uis_idle_body_instructions = body

    @staticmethod
    def _uis_idle_read_u32(remote: Remote, address: int) -> int:
        raw = bytes.fromhex(remote.command(f"m{address:x},4"))
        if len(raw) != 4:
            raise RuntimeError("QEMU UI-idle observer short memory read")
        return int.from_bytes(raw, "little")

    @staticmethod
    def _uis_idle_pc(remote: Remote, registers: dict[str, int]) -> int:
        raw = bytes.fromhex(remote.command(f"p{registers['pc']:x}"))
        if len(raw) != 4:
            raise RuntimeError("QEMU UI-idle observer short PC read")
        return int.from_bytes(raw, "little") & ~1

    def _wait_for_uis_idle(
            self, remote: Remote, registers: dict[str, int], address: int,
    ) -> int:
        monitor = self._network_monitor
        pause_sequence = monitor.pause_sequence if monitor is not None else 0
        while True:
            reply = remote.continue_execution()
            if self._uis_idle_pc(remote, registers) == address:
                return self._uis_idle_read_u32(remote, 0x10000010)
            latest = monitor.pause_sequence if monitor is not None else 0
            if (not reply or not reply.startswith(("S02", "T02")) or
                    latest == pause_sequence or self._uis_idle_stop.is_set()):
                raise RuntimeError("QEMU UI-idle observer unexpected stop")
            # QMP inspection resumes the VM. Re-arm GDB's stop reply after its
            # SIGINT; command transmission waits for the snapshot control lock.
            pause_sequence = latest

    def _observe_uis_idle(
            self, remote: Remote, registers: dict[str, int],
    ) -> None:
        assert self._uis_idle_addresses is not None
        entry_address, body_address = self._uis_idle_addresses
        entry_armed = True
        body_armed = False
        try:
            entry = self._wait_for_uis_idle(remote, registers, entry_address)
            remote.breakpoint(entry_address, False)
            entry_armed = False
            self._set_uis_idle_status("entry-seen", entry=entry)
            remote.breakpoint(body_address, True)
            body_armed = True
            body = self._wait_for_uis_idle(remote, registers, body_address)
            remote.breakpoint(body_address, False)
            body_armed = False
            self._set_uis_idle_status("confirmed", entry=entry, body=body)
        except Exception:
            if not self._uis_idle_stop.is_set():
                self._set_uis_idle_status("observer-failed")
        finally:
            for address, armed in ((entry_address, entry_armed),
                                   (body_address, body_armed)):
                if armed:
                    try:
                        remote.breakpoint(address, False)
                    except Exception:
                        pass
            if (not self._uis_idle_stop.is_set()
                    and self.process.poll() is None):
                try:
                    if remote.command("D") != "OK":
                        self._set_uis_idle_status("observer-failed")
                except Exception:
                    self._set_uis_idle_status("observer-failed")
            try:
                remote.sock.close()
            except OSError:
                pass
            self._uis_idle_socket = None

    def _start_uis_idle_observer(self, remote: Remote,
                                  sock: socket.socket) -> None:
        assert self._uis_idle_addresses is not None
        registers = remote.register_map()
        if "pc" not in registers:
            raise RuntimeError("QEMU UI-idle observer missing PC register")
        remote.breakpoint(self._uis_idle_addresses[0], True)
        self._uis_idle_socket = sock
        self._uis_idle_worker = threading.Thread(
            target=self._observe_uis_idle, args=(remote, registers),
            name="msm5xxx-qemu-uis-idle", daemon=True,
        )
        self._uis_idle_worker.start()

    def _stop_uis_idle_observer(self) -> None:
        self._uis_idle_stop.set()
        sock = self._uis_idle_socket
        if sock is not None:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
        thread = self._uis_idle_worker
        if thread is not None and thread is not threading.current_thread():
            thread.join(1)

    def rex_idle_candidate_snapshot(self) -> dict[str, int | str | None]:
        """Return a read-only observation of one exact REX-idle candidate."""
        with self._rex_idle_candidate_lock:
            return {
                "status": self._rex_idle_candidate_status,
                "address": self._rex_idle_candidate_address,
                "instructions": self._rex_idle_candidate_instructions,
            }

    def _set_rex_idle_candidate_status(
            self, status: str, instructions: int | None = None,
    ) -> None:
        with self._rex_idle_candidate_lock:
            self._rex_idle_candidate_status = status
            if instructions is not None:
                self._rex_idle_candidate_instructions = instructions

    def _observe_rex_idle_candidate(
            self, remote: Remote, registers: dict[str, int],
    ) -> None:
        assert self._rex_idle_candidate_address is not None
        address = self._rex_idle_candidate_address
        armed = True
        try:
            instructions = self._wait_for_uis_idle(remote, registers, address)
            remote.breakpoint(address, False)
            armed = False
            self._set_rex_idle_candidate_status("seen", instructions)
        except Exception:
            if not self._rex_idle_candidate_stop.is_set():
                self._set_rex_idle_candidate_status("observer-failed")
        finally:
            if armed:
                try:
                    remote.breakpoint(address, False)
                except Exception:
                    pass
            if (not self._rex_idle_candidate_stop.is_set()
                    and self.process.poll() is None):
                try:
                    if remote.command("D") != "OK":
                        self._set_rex_idle_candidate_status("observer-failed")
                except Exception:
                    self._set_rex_idle_candidate_status("observer-failed")
            try:
                remote.sock.close()
            except OSError:
                pass
            self._rex_idle_candidate_socket = None

    def _start_rex_idle_candidate_observer(
            self, remote: Remote, sock: socket.socket,
    ) -> None:
        assert self._rex_idle_candidate_address is not None
        registers = remote.register_map()
        if "pc" not in registers:
            raise RuntimeError("QEMU REX-idle observer missing PC register")
        remote.breakpoint(self._rex_idle_candidate_address, True)
        self._rex_idle_candidate_socket = sock
        self._rex_idle_candidate_worker = threading.Thread(
            target=self._observe_rex_idle_candidate, args=(remote, registers),
            name="msm5xxx-qemu-rex-idle", daemon=True,
        )
        self._rex_idle_candidate_worker.start()

    def _stop_rex_idle_candidate_observer(self) -> None:
        self._rex_idle_candidate_stop.set()
        sock = self._rex_idle_candidate_socket
        if sock is not None:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
        thread = self._rex_idle_candidate_worker
        if thread is not None and thread is not threading.current_thread():
            thread.join(1)
