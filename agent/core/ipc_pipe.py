r"""
ipc_pipe.py — Asynchronous Windows Named Pipe server and framed JSON protocol.

Security & framing invariants:
  - Transport: \\.\pipe\CryptoVeilAgentV2 (or CRYPTOVEIL_PIPE_NAME in isolated tests)
  - Rejects remote network clients (PIPE_REJECT_REMOTE_CLIENTS = 0x00000008).
  - Restrictive Win32 DACL allowing SYSTEM, Administrators, and Authenticated Users (no Everyone/Network).
  - Inspects peer PID + Process Token SID via GetNamedPipeClientProcessId + OpenProcess + GetTokenInformation.
  - 4-byte little-endian unsigned int length prefix + UTF-8 JSON frame, max 4 MiB.
  - Supports RPC request/response (request_id) and push event frames on subscribed pipe connections.
"""
from __future__ import annotations

import asyncio
import json
import logging
import os
import struct
import sys
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Coroutine, Optional

log = logging.getLogger("cryptoveil.core.ipc")

DEFAULT_PIPE_NAME = r"\\.\pipe\CryptoVeilAgentV2"
MAX_FRAME_BYTES = 4 * 1024 * 1024
PIPE_REJECT_REMOTE_CLIENTS = 0x00000008
PROTOCOL_VERSION = 2


@dataclass
class PipeCallerContext:
    connection_id: str
    client_pid: Optional[int] = None
    windows_sid: str = ""
    windows_account: str = ""
    is_windows_admin: bool = False
    client_role: str = "unknown"  # "desktop" | "browser_host" | "cli"


def resolve_pipe_name(override: Optional[str] = None) -> str:
    if override:
        return override
    return os.environ.get("CRYPTOVEIL_PIPE_NAME", DEFAULT_PIPE_NAME)


def _get_token_context_sids() -> tuple[str, bool, Optional[str]]:
    """Returns (owner_user_sid, is_low_integrity, appcontainer_sid_if_present)."""
    try:
        import win32api
        import win32security
        tok = win32security.OpenProcessToken(win32api.GetCurrentProcess(), win32security.TOKEN_QUERY)
        try:
            u_sid, _ = win32security.GetTokenInformation(tok, win32security.TokenUser)
            user_sid = win32security.ConvertSidToStringSid(u_sid)
            is_low = False
            pkg_sid = None
            groups = win32security.GetTokenInformation(tok, win32security.TokenGroups)
            for sid, _ in groups:
                if win32security.ConvertSidToStringSid(sid) == "S-1-16-4096":
                    is_low = True
                    break
            if is_low:
                dacl = win32security.GetTokenInformation(tok, win32security.TokenDefaultDacl)
                for i in range(dacl.GetAceCount()):
                    s = win32security.ConvertSidToStringSid(dacl.GetAce(i)[2])
                    if s.startswith("S-1-15-2-"):
                        pkg_sid = s
                        break
            return user_sid, is_low, pkg_sid
        finally:
            win32api.CloseHandle(tok)
    except Exception:
        return "", False, None


def _create_restrictive_security_attributes():
    """Creates a Win32 SECURITY_ATTRIBUTES denying remote network logon and allowing local SYSTEM/Admins/Interactive Users."""
    import win32security

    owner_sid, is_low, pkg_sid = _get_token_context_sids()
    il_ace = "S:(ML;;NW;;;LW)" if is_low else "S:(ML;;NW;;;ME)"
    # 0x12019f = FILE_GENERIC_READ | FILE_GENERIC_WRITE without FILE_CREATE_PIPE_INSTANCE
    aces = [
        "(D;;GA;;;NU)",
        "(A;;GA;;;SY)",
        "(A;;GA;;;BA)",
        "(A;;0x12019f;;;IU)",
        "(A;;0x12019f;;;AU)",
    ]
    if owner_sid:
        aces.append(f"(A;;0x12019f;;;{owner_sid})")
    if is_low and pkg_sid:
        aces.append(f"(A;;FA;;;{pkg_sid})")
    prefix = f"O:{owner_sid}" if owner_sid else ""
    sddl = f"{prefix}D:{''.join(aces)}{il_ace}"
    try:
        sd = win32security.ConvertStringSecurityDescriptorToSecurityDescriptor(
            sddl, win32security.SDDL_REVISION_1
        )
    except Exception:
        sd = win32security.ConvertStringSecurityDescriptorToSecurityDescriptor(
            f"{prefix}D:{''.join(aces)}",
            win32security.SDDL_REVISION_1,
        )
    sa = win32security.SECURITY_ATTRIBUTES()
    sa.SECURITY_DESCRIPTOR = sd
    sa.bInheritHandle = False
    return sa


def _inspect_pipe_client_identity(pipe_handle) -> tuple[Optional[int], str, str, bool]:
    """Reads client PID and resolves its Windows SID from kernel handle."""
    if sys.platform != "win32":
        return None, "", "", False
    try:
        import ctypes
        import win32api
        import win32security

        pid = ctypes.c_ulong(0)
        ok = ctypes.windll.kernel32.GetNamedPipeClientProcessId(int(pipe_handle), ctypes.byref(pid))
        if not ok or pid.value == 0:
            return None, "", "", False
        client_pid = int(pid.value)

        proc_handle = win32api.OpenProcess(0x1000, False, client_pid)  # PROCESS_QUERY_LIMITED_INFORMATION
        try:
            tok = win32security.OpenProcessToken(proc_handle, win32security.TOKEN_QUERY)
            try:
                user_sid, _ = win32security.GetTokenInformation(tok, win32security.TokenUser)
                sid_str = win32security.ConvertSidToStringSid(user_sid)
                name, dom, _ = win32security.LookupAccountSid(None, user_sid)
                admin_sid = win32security.CreateWellKnownSid(win32security.WinBuiltinAdministratorsSid)
                is_admin = bool(win32security.CheckTokenMembership(None, admin_sid))
                return client_pid, sid_str, f"{dom}\\{name}", is_admin
            finally:
                win32api.CloseHandle(tok)
        finally:
            win32api.CloseHandle(proc_handle)
    except Exception as exc:
        log.debug("Pipe caller inspection fallback: %s", exc)
        return None, "", "", False


def _read_exact_overlapped(handle, size: int) -> bytes:
    import pywintypes
    import win32event
    import win32file
    chunks = []
    remaining = size
    ev = win32event.CreateEvent(None, True, False, None)
    try:
        while remaining > 0:
            ov = pywintypes.OVERLAPPED()
            ov.hEvent = ev
            win32event.ResetEvent(ev)
            hr, buf = win32file.ReadFile(handle, remaining, ov)
            n = win32file.GetOverlappedResult(handle, ov, True)
            if n == 0:
                raise EOFError("Pipe closed by peer")
            chunks.append(bytes(buf[:n]))
            remaining -= n
    except pywintypes.error as exc:
        if exc.winerror in (109, 232, 233):  # ERROR_BROKEN_PIPE / NO_DATA / PIPE_NOT_CONNECTED
            raise EOFError("Pipe closed by peer")
        raise
    finally:
        win32file.CloseHandle(ev)
    return b"".join(chunks)


def _write_exact_overlapped(handle, data: bytes) -> None:
    import pywintypes
    import win32event
    import win32file
    ev = win32event.CreateEvent(None, True, False, None)
    try:
        ov = pywintypes.OVERLAPPED()
        ov.hEvent = ev
        win32file.WriteFile(handle, data, ov)
        win32file.GetOverlappedResult(handle, ov, True)
    finally:
        win32file.CloseHandle(ev)


def _read_exact_from_pipe(handle, size: int, overlapped: bool = False) -> bytes:
    if overlapped:
        return _read_exact_overlapped(handle, size)
    import win32file
    chunks = []
    remaining = size
    while remaining > 0:
        hr, data = win32file.ReadFile(handle, remaining)
        if not data:
            raise EOFError("Pipe closed by peer")
        chunks.append(data)
        remaining -= len(data)
    return b"".join(chunks)


def read_framed_message_sync(handle, overlapped: bool = False) -> dict[str, Any]:
    hdr = _read_exact_from_pipe(handle, 4, overlapped=overlapped)
    (length,) = struct.unpack("<I", hdr)
    if length <= 0 or length > MAX_FRAME_BYTES:
        raise ValueError(f"Invalid frame length: {length}")
    payload = _read_exact_from_pipe(handle, length, overlapped=overlapped)
    obj = json.loads(payload.decode("utf-8"))
    if not isinstance(obj, dict):
        raise ValueError("Pipe frame JSON root must be an object")
    return obj


def write_framed_message_sync(handle, payload: dict[str, Any], overlapped: bool = False) -> None:
    import win32file
    raw = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    if len(raw) > MAX_FRAME_BYTES:
        raise ValueError(f"Response frame exceeds {MAX_FRAME_BYTES} bytes")
    frame = struct.pack("<I", len(raw)) + raw
    if overlapped:
        _write_exact_overlapped(handle, frame)
    else:
        win32file.WriteFile(handle, frame)


@dataclass
class _PeerWriter:
    connection_id: str
    handle: Any
    caller: PipeCallerContext
    write_lock: threading.Lock = field(default_factory=threading.Lock)
    closed: bool = False
    subscribed_session: Optional[str] = None
    subscribed_cursor: int = 0

    def send(self, obj: dict[str, Any]) -> bool:
        if self.closed:
            return False
        with self.write_lock:
            if self.closed:
                return False
            try:
                write_framed_message_sync(self.handle, obj, overlapped=True)
                return True
            except Exception:
                self.closed = True
                return False


RpcHandler = Callable[[PipeCallerContext, dict[str, Any], Callable[[dict[str, Any]], bool]], Coroutine[Any, Any, dict[str, Any]]]


class WindowsNamedPipeServer:
    """
    Threaded Win32 Named Pipe listener dispatching JSON-RPC requests onto the agent asyncio loop.
    Supports multiple simultaneous local desktop/browser-host clients cleanly.
    """

    def __init__(
        self,
        loop: asyncio.AbstractEventLoop,
        rpc_handler: RpcHandler,
        on_disconnect: Optional[Callable[[str], None]] = None,
        pipe_name: Optional[str] = None,
    ) -> None:
        self.pipe_name = resolve_pipe_name(pipe_name)
        self._loop = loop
        self._rpc_handler = rpc_handler
        self._on_disconnect = on_disconnect
        self._running = False
        self._accept_thread: Optional[threading.Thread] = None
        self._peers: dict[str, _PeerWriter] = {}
        self._peers_lock = threading.Lock()
        self._conn_seq = 0
        self._ready_event = threading.Event()

    def start(self) -> None:
        if sys.platform != "win32":
            raise RuntimeError("WindowsNamedPipeServer requires win32 platform")
        self._running = True
        self._ready_event.clear()
        self._accept_thread = threading.Thread(target=self._accept_loop, name="CryptoVeilPipeAccept", daemon=True)
        self._accept_thread.start()
        if not self._ready_event.wait(timeout=5.0):
            raise RuntimeError("Timed out waiting for Named Pipe instance creation")
        log.info("Named pipe IPC listening on %s", self.pipe_name)

    def stop(self) -> None:
        self._running = False
        # Poke dummy connect to unblock ConnectNamedPipe
        try:
            import win32file
            h = win32file.CreateFile(
                self.pipe_name,
                win32file.GENERIC_READ | win32file.GENERIC_WRITE,
                0, None, win32file.OPEN_EXISTING, 0, None,
            )
            win32file.CloseHandle(h)
        except Exception:
            pass
        with self._peers_lock:
            for pw in list(self._peers.values()):
                pw.closed = True
                try:
                    import win32file
                    win32file.CloseHandle(pw.handle)
                except Exception:
                    pass
            self._peers.clear()

    def push_to_connection(self, connection_id: str, frame: dict[str, Any]) -> bool:
        with self._peers_lock:
            pw = self._peers.get(connection_id)
        if not pw:
            return False
        return pw.send(frame)

    def broadcast_to_peers(self, predicate: Callable[[_PeerWriter], bool], frame_factory: Callable[[_PeerWriter], dict[str, Any]]) -> int:
        with self._peers_lock:
            targets = [pw for pw in self._peers.values() if not pw.closed and predicate(pw)]
        sent = 0
        for pw in targets:
            if pw.send(frame_factory(pw)):
                sent += 1
        return sent

    def _create_pipe_instance(self):
        import win32file
        import win32pipe
        sa = _create_restrictive_security_attributes()
        open_mode = win32pipe.PIPE_ACCESS_DUPLEX | win32file.FILE_FLAG_OVERLAPPED
        pipe_mode = win32pipe.PIPE_TYPE_BYTE | win32pipe.PIPE_READMODE_BYTE | win32pipe.PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS
        return win32pipe.CreateNamedPipe(
            self.pipe_name,
            open_mode,
            pipe_mode,
            win32pipe.PIPE_UNLIMITED_INSTANCES,
            65536,
            65536,
            0,
            sa,
        )

    def _accept_loop(self) -> None:
        import pywintypes
        import win32event
        import win32file
        import win32pipe

        while self._running:
            handle = None
            conn_ev = None
            try:
                handle = self._create_pipe_instance()
                self._ready_event.set()
                conn_ev = win32event.CreateEvent(None, True, False, None)
                ov = pywintypes.OVERLAPPED()
                ov.hEvent = conn_ev
                try:
                    rc = win32pipe.ConnectNamedPipe(handle, ov)
                    if rc != 0:
                        win32file.GetOverlappedResult(handle, ov, True)
                except pywintypes.error as exc:
                    # 535 = ERROR_PIPE_CONNECTED, 997 = ERROR_IO_PENDING
                    if exc.winerror == 997:
                        win32file.GetOverlappedResult(handle, ov, True)
                    elif exc.winerror != 535:
                        raise
                win32file.CloseHandle(conn_ev)
                conn_ev = None

                if not self._running:
                    win32file.CloseHandle(handle)
                    break

                self._conn_seq += 1
                conn_id = f"PIPE-{self._conn_seq}"
                pid, sid, acct, is_admin = _inspect_pipe_client_identity(handle)
                caller = PipeCallerContext(
                    connection_id=conn_id,
                    client_pid=pid,
                    windows_sid=sid,
                    windows_account=acct,
                    is_windows_admin=is_admin,
                )
                pw = _PeerWriter(connection_id=conn_id, handle=handle, caller=caller)
                with self._peers_lock:
                    self._peers[conn_id] = pw

                t = threading.Thread(
                    target=self._serve_client,
                    args=(pw,),
                    name=f"CryptoVeilPipe-{conn_id}",
                    daemon=True,
                )
                t.start()
            except Exception as exc:
                if handle is not None:
                    try:
                        win32file.CloseHandle(handle)
                    except Exception:
                        pass
                if self._running:
                    log.warning("Pipe accept error: %s", exc)
                    time.sleep(0.2)

    def _serve_client(self, pw: _PeerWriter) -> None:
        import win32file
        try:
            while self._running and not pw.closed:
                msg = read_framed_message_sync(pw.handle, overlapped=True)
                req_id = msg.get("request_id")
                try:
                    fut = asyncio.run_coroutine_threadsafe(
                        self._rpc_handler(pw.caller, msg, pw.send),
                        self._loop,
                    )
                    deadline = min(float(msg.get("timeout_sec") or 15.0), 30.0)
                    resp = fut.result(timeout=deadline)
                except Exception as exc:
                    resp = {
                        "version": PROTOCOL_VERSION,
                        "request_id": req_id,
                        "ok": False,
                        "error": {"code": "rpc_error", "message": str(exc)},
                    }
                if req_id is not None and "request_id" not in resp:
                    resp["request_id"] = req_id
                resp.setdefault("version", PROTOCOL_VERSION)
                if not pw.send(resp):
                    break
        except EOFError:
            pass
        except Exception as exc:
            log.debug("Pipe client %s disconnected: %s", pw.connection_id, exc)
        finally:
            pw.closed = True
            with self._peers_lock:
                self._peers.pop(pw.connection_id, None)
            try:
                win32file.FlushFileBuffers(pw.handle)
            except Exception:
                pass
            try:
                win32file.CloseHandle(pw.handle)
            except Exception:
                pass
            if self._on_disconnect:
                try:
                    self._on_disconnect(pw.connection_id)
                except Exception:
                    pass


def call_named_pipe(
    request: dict[str, Any],
    pipe_name: Optional[str] = None,
    timeout_sec: float = 10.0,
) -> dict[str, Any]:
    """Synchronous framed RPC call helper for CLI tools and integration tests."""
    import pywintypes
    import win32file
    import win32pipe

    target = resolve_pipe_name(pipe_name)
    deadline = time.monotonic() + timeout_sec
    handle = None
    while True:
        try:
            handle = win32file.CreateFile(
                target,
                win32file.GENERIC_READ | win32file.GENERIC_WRITE,
                0,
                None,
                win32file.OPEN_EXISTING,
                0,
                None,
            )
            break
        except pywintypes.error as exc:
            if exc.winerror in (2, 231, 121) and time.monotonic() < deadline:
                if exc.winerror == 231:
                    try:
                        win32pipe.WaitNamedPipe(target, 300)
                    except pywintypes.error:
                        time.sleep(0.05)
                else:
                    time.sleep(0.05)
                continue
            raise

    try:
        req = {"version": PROTOCOL_VERSION, "request_id": request.get("request_id") or "sync-1", **request}
        write_framed_message_sync(handle, req)
        return read_framed_message_sync(handle)
    finally:
        win32file.CloseHandle(handle)
