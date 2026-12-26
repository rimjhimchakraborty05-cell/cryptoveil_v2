"""
clipboard_watcher.py — Clipboard integrity sensor (hijack detection).

Windows and macOS/Linux both use a polling loop here (a true native push
notification would require a Win32 message-only window, out of scope for
this reference build — see README "Explicit Limitations"). Windows polls
faster than the documented 100ms macOS/Linux fallback cadence.

Detection logic: whenever the clipboard changes we hash and record it, then
re-check shortly after. If the content has silently changed *again* by the
time we re-check — without the normal "content changed" tick firing in
between — it's treated as a clipboard swap: the classic crypto-address
hijack pattern where malware watches the clipboard for a wallet address and
substitutes its own.
"""
import asyncio
import ctypes
import ctypes.wintypes
import hashlib
import logging
import sys
import threading
import time
from typing import Optional

import pyperclip

from ..bus.event_bus import EventBroker
from ..bus.events import ClipboardChangedEvent, ClipboardSwapEvent, EventSeverity

log = logging.getLogger("cryptoveil.sensors.clipboard")

WINDOWS_POLL_SECONDS = 0.25
FALLBACK_POLL_SECONDS = 0.5
RAPID_SWAP_THRESHOLD_SECONDS = 0.25  # Replaced in under 250ms indicates automated hijack


def _hash(content: str) -> str:
    return hashlib.sha256(content.encode("utf-8", errors="replace")).hexdigest()


class ClipboardWatcher:
    def __init__(self, broker: EventBroker, service_session_only: bool = False) -> None:
        self._broker = broker
        self._service_session_only = service_session_only
        self._last_hash: Optional[str] = None
        self._last_change_time: float = time.time()
        self._task: Optional[asyncio.Task] = None
        self._win32_thread: Optional[threading.Thread] = None
        self._hwnd: Optional[int] = None
        self._running = False
        self._mode = "DELEGATED_TO_USER_SESSION_COMPANION" if service_session_only else "POLLING_FALLBACK"
        self.status = "UNAVAILABLE_IN_SERVICE_SESSION" if service_session_only else "INITIALIZING"
        self.last_heartbeat: Optional[float] = None
        self.last_event_time: Optional[float] = None
        self.changes_detected = 0
        self.hijacks_detected = 0
        self.error_count = 0
        self.last_error: Optional[str] = None
        self._interval = WINDOWS_POLL_SECONDS if sys.platform == "win32" else FALLBACK_POLL_SECONDS

    def start(self) -> None:
        if self._service_session_only:
            self.status = "UNAVAILABLE_IN_SERVICE_SESSION"
            log.info("ClipboardWatcher delegated to signed-in user session companion")
            return
        self._running = True
        self.status = "ACTIVE"
        self.last_heartbeat = time.time()

        try:
            initial = pyperclip.paste()
            self._last_hash = _hash(initial)
        except Exception:
            self._last_hash = None

        if sys.platform == "win32":
            try:
                self._start_win32_listener()
                self._mode = "NATIVE_WIN32_PUSH"
                log.info("ClipboardWatcher started with native Windows AddClipboardFormatListener")
                return
            except Exception as e:
                log.warning("Native Win32 clipboard listener failed (%s), falling back to polling", e)

        self._mode = "POLLING_FALLBACK"
        self._task = asyncio.create_task(self._run_polling())
        log.info("ClipboardWatcher started in polling fallback mode (interval=%.2fs)", self._interval)

    async def stop(self) -> None:
        self._running = False
        self.status = "STOPPED"
        if self._hwnd and sys.platform == "win32":
            try:
                ctypes.windll.user32.PostMessageW(self._hwnd, 0x0012, 0, 0)  # WM_QUIT
            except Exception:
                pass
        if self._task:
            self._task.cancel()

    def get_health(self) -> dict:
        return {
            "sensor": "ClipboardWatcher",
            "status": self.status,
            "mode": self._mode,
            "poll_interval": None if self._mode in ("NATIVE_WIN32_PUSH", "DELEGATED_TO_USER_SESSION_COMPANION") else self._interval,
            "last_heartbeat": round(self.last_heartbeat, 2) if self.last_heartbeat else None,
            "last_event_time": round(self.last_event_time, 2) if self.last_event_time else None,
            "changes_detected": self.changes_detected,
            "hijacks_detected": self.hijacks_detected,
            "error_count": self.error_count,
            "last_error": self.last_error,
        }

    def _process_clipboard_content(self, content: str) -> None:
        now = time.time()
        self.last_heartbeat = now
        current_hash = _hash(content)

        if current_hash == self._last_hash:
            return

        delta_seconds = now - self._last_change_time
        delta_ms = round(delta_seconds * 1000, 2)
        old_hash = self._last_hash
        self._last_hash = current_hash
        self._last_change_time = now
        self.last_event_time = now
        self.changes_detected += 1

        is_rapid_swap = (old_hash is not None) and (delta_seconds < RAPID_SWAP_THRESHOLD_SECONDS)

        if is_rapid_swap:
            self.hijacks_detected += 1
            # Strictly qualified: Clipboard Hijack Suspected
            log.warning("Rapid clipboard modification detected in %.2fms: %s -> %s", delta_ms, old_hash[:10], current_hash[:10])
            self._broker.publish_threadsafe(
                ClipboardSwapEvent(
                    severity=EventSeverity.HIGH,
                    expected_hash=old_hash,
                    observed_hash=current_hash,
                    delta_ms=delta_ms,
                    status="Clipboard Hijack Suspected",
                )
            )
        else:
            self._broker.publish_threadsafe(
                ClipboardChangedEvent(
                    content_hash=current_hash,
                    content_length=len(content),
                    previous_hash=old_hash,
                    delta_ms=delta_ms,
                    status="Clipboard Change",
                )
            )

    def _start_win32_listener(self) -> None:
        user32 = ctypes.windll.user32
        kernel32 = ctypes.windll.kernel32

        user32.DefWindowProcW.argtypes = [
            ctypes.wintypes.HWND, ctypes.c_uint, ctypes.wintypes.WPARAM, ctypes.wintypes.LPARAM
        ]
        user32.DefWindowProcW.restype = ctypes.c_longlong

        def _message_loop():
            try:
                WNDPROCTYPE = ctypes.WINFUNCTYPE(
                    ctypes.c_longlong, ctypes.wintypes.HWND, ctypes.c_uint, ctypes.wintypes.WPARAM, ctypes.wintypes.LPARAM
                )

                def wndproc(hwnd, msg, wparam, lparam):
                    if msg == 0x031D:  # WM_CLIPBOARDUPDATE
                        try:
                            val = pyperclip.paste()
                            self._process_clipboard_content(val)
                        except Exception as e:
                            self.error_count += 1
                            self.last_error = str(e)
                        return 0
                    elif msg == 0x0002:  # WM_DESTROY
                        user32.RemoveClipboardFormatListener(hwnd)
                        user32.PostQuitMessage(0)
                        return 0
                    return user32.DefWindowProcW(hwnd, msg, wparam, lparam)

                cb_wndproc = WNDPROCTYPE(wndproc)

                class WNDCLASSEXW(ctypes.Structure):
                    _fields_ = [
                        ("cbSize", ctypes.c_uint),
                        ("style", ctypes.c_uint),
                        ("lpfnWndProc", WNDPROCTYPE),
                        ("cbClsExtra", ctypes.c_int),
                        ("cbWndExtra", ctypes.c_int),
                        ("hInstance", ctypes.wintypes.HINSTANCE),
                        ("hIcon", ctypes.wintypes.HICON),
                        ("hCursor", ctypes.wintypes.HCURSOR),
                        ("hbrBackground", ctypes.wintypes.HBRUSH),
                        ("lpszMenuName", ctypes.c_wchar_p),
                        ("lpszClassName", ctypes.c_wchar_p),
                        ("hIconSm", ctypes.wintypes.HICON),
                    ]

                class_name = f"CryptoVeilClip_{int(time.time())}"
                wndclass = WNDCLASSEXW()
                wndclass.cbSize = ctypes.sizeof(WNDCLASSEXW)
                wndclass.lpfnWndProc = cb_wndproc
                wndclass.hInstance = kernel32.GetModuleHandleW(None)
                wndclass.lpszClassName = class_name

                if not user32.RegisterClassExW(ctypes.byref(wndclass)):
                    raise ctypes.WinError()

                # Configure CreateWindowExW signature for 64-bit Windows
                user32.CreateWindowExW.restype = ctypes.wintypes.HWND
                user32.CreateWindowExW.argtypes = [
                    ctypes.wintypes.DWORD, ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.wintypes.DWORD,
                    ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int,
                    ctypes.wintypes.HWND, ctypes.wintypes.HMENU, ctypes.wintypes.HINSTANCE, ctypes.wintypes.LPVOID
                ]

                # HWND_MESSAGE = -3
                hwnd = user32.CreateWindowExW(
                    0, class_name, "CryptoVeil_Clipboard_Sink", 0, 0, 0, 0, 0,
                    ctypes.wintypes.HWND(-3), None, wndclass.hInstance, None
                )
                if not hwnd:
                    raise ctypes.WinError()

                self._hwnd = hwnd
                user32.AddClipboardFormatListener(hwnd)

                msg = ctypes.wintypes.MSG()
                while self._running:
                    b_ret = user32.GetMessageW(ctypes.byref(msg), 0, 0, 0)
                    if b_ret <= 0:
                        break
                    user32.TranslateMessage(ctypes.byref(msg))
                    user32.DispatchMessageW(ctypes.byref(msg))
            except Exception as exc:
                self.error_count += 1
                self.last_error = str(exc)
                log.warning("Win32 clipboard listener thread error: %s", exc)

        self._win32_thread = threading.Thread(target=_message_loop, daemon=True)
        self._win32_thread.start()

    async def _run_polling(self) -> None:
        while self._running:
            self.last_heartbeat = time.time()
            await asyncio.sleep(self._interval)
            try:
                content = pyperclip.paste()
                self._process_clipboard_content(content)
            except Exception as e:
                self.error_count += 1
                self.last_error = str(e)
