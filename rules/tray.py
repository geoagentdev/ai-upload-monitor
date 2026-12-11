"""Poll committed alerts and deliver Windows notification-area balloons."""

import argparse
import ctypes
import hashlib
import json
import logging
import os
import sqlite3
import webbrowser
from collections import Counter
from contextlib import contextmanager, nullcontext
from ctypes import wintypes as win
from pathlib import Path
from tempfile import NamedTemporaryFile

from storage import StorageReader
from ui_alerts import POPUP_PRIORITIES, decode_alert, evidence_lines, system_created
from web import HOST, PORT, add_db_argument, background_web, port_number


LOG = logging.getLogger(__name__)


def can_notify(alert):
    return alert["priority"] in POPUP_PRIORITIES and alert["rule"] != "R8" and not system_created(alert)


def notification_text(alert):
    title = f"{alert['priority']} · {alert['rule']}"
    if description := alert["detail"].get("title") or alert["detail"].get("name"):
        title += f" · {description}"
    return title, "\n".join(f"{label} {' '.join(value.splitlines())}" for label, value in evidence_lines(alert))


class AlertPoller:
    def __init__(self, reader, backend, *, quiet=False, state_path=None):
        self.reader = reader
        self.backend = backend
        self.quiet = quiet
        self.state_path = state_path
        self.receipts = {}
        if state_path is not None:
            try:
                self.receipts = json.loads(state_path.read_text(encoding="utf-8"))
                if not isinstance(self.receipts, dict):
                    raise ValueError("托盘通知回执格式错误")
            except FileNotFoundError:
                pass
        self.filtered = {}
        self.dirty = False
        self.counts = Counter()
        self.available = False

    def set_quiet(self, quiet):
        self.quiet = quiet
        self.backend.update_status(self.counts, self.quiet, self.available)

    def save(self):
        if not self.dirty or self.state_path is None:
            return
        name = None
        try:
            with NamedTemporaryFile(mode="w", encoding="utf-8", dir=self.state_path.parent, delete=False) as stream:
                name = Path(stream.name)
                json.dump(self.receipts, stream, separators=(",", ":"))
            name.replace(self.state_path)
            self.dirty = False
        except OSError:
            LOG.exception("写入托盘通知回执失败")
        finally:
            if name is not None:
                try:
                    name.unlink(missing_ok=True)
                except OSError:
                    LOG.warning("无法清理临时通知回执 %s", name)

    def read_pending(self):
        with self.reader.snapshot(missing_ok=True) as db:
            if db is None or not db.execute("SELECT 1 FROM sqlite_schema WHERE type='table' AND name='alerts'").fetchone():
                return False, Counter(), []
            counts = Counter()
            pending = []
            retained_filters = {}
            # An ID can be revised in place and a replay can commit old timestamps.
            # Scan the lightweight headers instead of using time as a high-water mark.
            for row in db.execute("SELECT alert_id, rule, priority, updated_utc FROM alerts ORDER BY created_utc, alert_id"):
                alert_id, rule, priority, revision = row
                counts[priority] += 1
                receipt = self.receipts.get(alert_id)
                if priority not in POPUP_PRIORITIES or rule == "R8" or receipt is True or receipt == [rule, priority]:
                    continue
                fingerprint = (rule, priority, revision)
                if self.filtered.get(alert_id) == fingerprint:
                    retained_filters[alert_id] = fingerprint
                    continue
                alert = decode_alert(db.execute("SELECT * FROM alerts WHERE alert_id=?", (alert_id,)).fetchone())
                if can_notify(alert):
                    pending.append(alert)
                else:
                    retained_filters[alert_id] = fingerprint
            self.filtered = retained_filters
        return True, counts, pending

    def poll(self):
        try:
            self.available, self.counts, pending = self.read_pending()
        except (sqlite3.Error, ValueError):
            LOG.exception("读取托盘告警失败")
            self.available, pending = False, []
        self.backend.update_status(self.counts, self.quiet, self.available)
        for alert in pending:
            if self.quiet:
                receipt = [alert["rule"], alert["priority"]]
            elif self.backend.notify(*notification_text(alert), alert["priority"]):
                receipt = True
            else:
                continue
            self.receipts[alert["alert_id"]] = receipt
            self.dirty = True
        self.save()


def utf16_size(value):
    return len(value.encode("utf-16-le")) // 2


def shorten(value, limit):
    value = value.replace("\x00", " ")
    if utf16_size(value) <= limit:
        return value
    if limit < 2:
        return "…"[:limit]
    encoded = value.encode("utf-16-le")
    front = (limit - 1) // 2
    back = limit - 1 - front
    return encoded[:front * 2].decode("utf-16-le", "ignore") + "…" + encoded[-back * 2:].decode("utf-16-le", "ignore")


def fit_balloon(body):
    lines = body.split("\n")
    remaining = 255 - len(lines) + 1
    budgets = [0] * len(lines)
    for index in sorted(range(len(lines)), key=lambda index: utf16_size(lines[index])):
        # Reserve room for each link of the evidence chain before shortening long paths.
        count = budgets.count(0)
        budgets[index] = min(max(1, utf16_size(lines[index])), remaining // count)
        remaining -= budgets[index]
    return "\n".join(shorten(line, budget) for line, budget in zip(lines, budgets))


NIM_ADD, NIM_MODIFY, NIM_DELETE, NIM_SETFOCUS, NIM_SETVERSION = range(5)
NIF_MESSAGE, NIF_ICON, NIF_TIP, NIF_INFO, NIF_SHOWTIP = 1, 2, 4, 0x10, 0x80
WM_CLOSE, WM_NULL, WM_TIMER, WM_CONTEXTMENU, WM_TRAY = 0x10, 0, 0x113, 0x7B, 0x8001
NIN_SELECT, NIN_KEYSELECT, NIN_BALLOONUSERCLICK = 0x400, 0x401, 0x405
MENU_OPEN, MENU_QUIET, MENU_EXIT = 1, 2, 3
LRESULT = ctypes.c_ssize_t
UINT_PTR = ctypes.c_size_t


class Guid(ctypes.Structure):
    _fields_ = [("data1", win.DWORD), ("data2", win.WORD), ("data3", win.WORD), ("data4", win.BYTE * 8)]


class NotifyIconData(ctypes.Structure):
    _fields_ = [
        ("cbSize", win.DWORD), ("hWnd", win.HWND), ("uID", win.UINT), ("uFlags", win.UINT),
        ("uCallbackMessage", win.UINT), ("hIcon", win.HICON), ("szTip", win.WCHAR * 128),
        ("dwState", win.DWORD), ("dwStateMask", win.DWORD), ("szInfo", win.WCHAR * 256),
        ("uVersion", win.UINT), ("szInfoTitle", win.WCHAR * 64), ("dwInfoFlags", win.DWORD),
        ("guidItem", Guid), ("hBalloonIcon", win.HICON),
    ]


class WindowClass(ctypes.Structure):
    _fields_ = [
        ("style", win.UINT), ("lpfnWndProc", ctypes.c_void_p), ("cbClsExtra", ctypes.c_int),
        ("cbWndExtra", ctypes.c_int), ("hInstance", win.HINSTANCE), ("hIcon", win.HICON),
        ("hCursor", win.HANDLE), ("hbrBackground", win.HBRUSH), ("lpszMenuName", win.LPCWSTR),
        ("lpszClassName", win.LPCWSTR),
    ]


class Message(ctypes.Structure):
    _fields_ = [
        ("hwnd", win.HWND), ("message", win.UINT), ("wParam", win.WPARAM), ("lParam", win.LPARAM),
        ("time", win.DWORD), ("pt", win.POINT), ("lPrivate", win.DWORD),
    ]


def bind(dll, name, result, *args):
    function = getattr(dll, name)
    function.restype, function.argtypes = result, args
    return function


class Win32Tray:
    """Keep the Shell callbacks and menu on the interactive window thread."""

    def __init__(self, url):
        user = ctypes.WinDLL("user32", use_last_error=True)
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        shell = ctypes.WinDLL("shell32", use_last_error=True)
        self.shell_notify = bind(shell, "Shell_NotifyIconW", win.BOOL, win.DWORD, ctypes.POINTER(NotifyIconData))
        self.create_mutex = bind(kernel, "CreateMutexW", win.HANDLE, ctypes.c_void_p, win.BOOL, win.LPCWSTR)
        self.close_handle = bind(kernel, "CloseHandle", win.BOOL, win.HANDLE)
        self.instance = bind(kernel, "GetModuleHandleW", win.HMODULE, win.LPCWSTR)(None)
        self.register_window = bind(user, "RegisterClassW", win.ATOM, ctypes.POINTER(WindowClass))
        self.unregister_window = bind(user, "UnregisterClassW", win.BOOL, win.LPCWSTR, win.HINSTANCE)
        self.create_window = bind(user, "CreateWindowExW", win.HWND, win.DWORD, win.LPCWSTR, win.LPCWSTR, win.DWORD,
                                  ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int,
                                  win.HWND, win.HMENU, win.HINSTANCE, ctypes.c_void_p)
        self.destroy_window = bind(user, "DestroyWindow", win.BOOL, win.HWND)
        self.default_proc = bind(user, "DefWindowProcW", LRESULT, win.HWND, win.UINT, win.WPARAM, win.LPARAM)
        self.get_message = bind(user, "GetMessageW", ctypes.c_int, ctypes.POINTER(Message), win.HWND, win.UINT, win.UINT)
        self.dispatch = bind(user, "DispatchMessageW", LRESULT, ctypes.POINTER(Message))
        self.quit = bind(user, "PostQuitMessage", None, ctypes.c_int)
        self.post_message = bind(user, "PostMessageW", win.BOOL, win.HWND, win.UINT, win.WPARAM, win.LPARAM)
        self.set_timer = bind(user, "SetTimer", UINT_PTR, win.HWND, UINT_PTR, win.UINT, ctypes.c_void_p)
        self.kill_timer = bind(user, "KillTimer", win.BOOL, win.HWND, UINT_PTR)
        self.make_menu = bind(user, "CreatePopupMenu", win.HMENU)
        self.append_menu = bind(user, "AppendMenuW", win.BOOL, win.HMENU, win.UINT, UINT_PTR, win.LPCWSTR)
        self.track_menu = bind(user, "TrackPopupMenu", win.BOOL, win.HMENU, win.UINT, ctypes.c_int, ctypes.c_int,
                               ctypes.c_int, win.HWND, ctypes.c_void_p)
        self.destroy_menu = bind(user, "DestroyMenu", win.BOOL, win.HMENU)
        self.foreground = bind(user, "SetForegroundWindow", win.BOOL, win.HWND)
        self.cursor_position = bind(user, "GetCursorPos", win.BOOL, ctypes.POINTER(win.POINT))
        self.icon = bind(user, "LoadIconW", win.HICON, win.HINSTANCE, ctypes.c_void_p)(None, 32512)  # IDI_APPLICATION
        self.taskbar_created = bind(user, "RegisterWindowMessageW", win.UINT, win.LPCWSTR)("TaskbarCreated")
        self.window_proc = ctypes.WINFUNCTYPE(LRESULT, win.HWND, win.UINT, win.WPARAM, win.LPARAM)(self.handle_message)
        self.hwnd = None
        self.ready = False
        self.tooltip = "AI 外传监测"
        self.url = url

    @contextmanager
    def instance_lock(self, path):
        key = hashlib.sha256(os.path.normcase(str(path)).encode("utf-8")).hexdigest()
        handle = self.create_mutex(None, False, "Local\\AiUploadMonitorTray-" + key)
        error = ctypes.get_last_error()
        if not handle:
            raise ctypes.WinError(error)
        try:
            if error == 183:  # ERROR_ALREADY_EXISTS
                raise OSError("当前 Windows 会话已运行此数据库的托盘")
            yield
        finally:
            self.close_handle(handle)

    def icon_data(self, flags=0):
        return NotifyIconData(cbSize=ctypes.sizeof(NotifyIconData), hWnd=self.hwnd, uID=1, uFlags=flags)

    def install_icon(self):
        data = self.icon_data(NIF_MESSAGE | NIF_ICON | NIF_TIP | NIF_SHOWTIP)
        data.uCallbackMessage, data.hIcon, data.szTip = WM_TRAY, self.icon, self.tooltip
        if not self.shell_notify(NIM_ADD, ctypes.byref(data)):
            return False
        data.uVersion = 4
        self.version4 = bool(self.shell_notify(NIM_SETVERSION, ctypes.byref(data)))
        return True

    def update_status(self, counts, quiet, available):
        mode = "静默" if quiet else "通知开启"
        detail = (f"告警 {sum(counts.values())} · 高 {counts['高']} · 警告 {counts['警告']}"
                  if available else "等待告警数据库")
        tooltip = f"AI 外传监测 · {mode}\n{detail}"
        if tooltip != self.tooltip:
            data = self.icon_data(NIF_TIP | NIF_SHOWTIP)
            data.szTip = shorten(tooltip, 127)
            if self.shell_notify(NIM_MODIFY, ctypes.byref(data)):
                self.tooltip = data.szTip

    def notify(self, title, body, priority):
        data = self.icon_data(NIF_INFO)
        data.szInfoTitle = shorten(title, 63)
        data.szInfo = fit_balloon(body)
        data.dwInfoFlags = 3 if priority == "高" else 2  # NIIF_ERROR / NIIF_WARNING
        return bool(self.shell_notify(NIM_MODIFY, ctypes.byref(data)))

    def menu(self, wparam):
        point = win.POINT()
        if self.version4:
            point.x = ctypes.c_short(wparam & 0xFFFF).value
            point.y = ctypes.c_short((wparam >> 16) & 0xFFFF).value
        if not self.version4 or (point.x, point.y) == (-1, -1):
            self.cursor_position(ctypes.byref(point))
        menu = self.make_menu()
        if not menu:
            raise ctypes.WinError()
        try:
            self.append_menu(menu, 0, MENU_OPEN, "打开本机网页")
            self.append_menu(menu, 0x8 if self.poller.quiet else 0, MENU_QUIET, "静默模式")
            self.append_menu(menu, 0, MENU_EXIT, "退出")
            self.foreground(self.hwnd)
            # TPM_RIGHTBUTTON | TPM_NONOTIFY | TPM_RETURNCMD
            command = self.track_menu(menu, 0x182, point.x, point.y, 0, self.hwnd, None)
            self.post_message(self.hwnd, WM_NULL, 0, 0)
            self.shell_notify(NIM_SETFOCUS, ctypes.byref(self.icon_data()))
        finally:
            self.destroy_menu(menu)
        if command == MENU_OPEN:
            webbrowser.open(self.url)
        elif command == MENU_QUIET:
            self.poller.set_quiet(not self.poller.quiet)
            if self.poller.quiet:
                self.shell_notify(NIM_MODIFY, ctypes.byref(self.icon_data(NIF_INFO)))
        elif command == MENU_EXIT:
            self.quit(0)

    def handle_message(self, hwnd, message, wparam, lparam):
        try:
            if message == WM_CLOSE:
                self.quit(0)
                return 0
            if message == self.taskbar_created and self.ready:
                self.install_icon()
                return 0
            if message == WM_TRAY and self.ready:
                event = lparam & 0xFFFF
                if event == (WM_CONTEXTMENU if self.version4 else 0x205):  # WM_RBUTTONUP in legacy mode
                    self.menu(wparam)
                elif event in (NIN_SELECT, NIN_KEYSELECT, NIN_BALLOONUSERCLICK):
                    webbrowser.open(self.url)
                return 0
        except Exception:
            LOG.exception("处理托盘消息失败")
        return self.default_proc(hwnd, message, wparam, lparam)

    def run(self, poller, interval_ms):
        self.poller = poller
        name = "AiUploadMonitorTray"
        window_class = WindowClass(lpfnWndProc=ctypes.cast(self.window_proc, ctypes.c_void_p),
                                   hInstance=self.instance, lpszClassName=name)
        if not self.register_window(ctypes.byref(window_class)):
            raise ctypes.WinError()
        try:
            self.hwnd = self.create_window(0, name, name, 0, 0, 0, 0, 0, None, None, self.instance, None)
            if not self.hwnd:
                raise ctypes.WinError()
            if not self.install_icon():
                raise OSError("无法创建通知区图标，请在 Windows 交互桌面运行")
            self.ready = True
            timer = self.set_timer(self.hwnd, 1, interval_ms, None)
            if not timer:
                raise ctypes.WinError()
            try:
                poller.poll()
                message = Message()
                while (result := self.get_message(ctypes.byref(message), None, 0, 0)) > 0:
                    if message.hwnd == self.hwnd and message.message == WM_TIMER and message.wParam == timer:
                        poller.poll()
                    else:
                        self.dispatch(ctypes.byref(message))
                if result == -1:
                    raise ctypes.WinError()
            finally:
                self.kill_timer(self.hwnd, timer)
        finally:
            if self.ready:
                self.shell_notify(NIM_DELETE, ctypes.byref(self.icon_data()))
                self.ready = False
            if self.hwnd:
                self.destroy_window(self.hwnd)
            self.unregister_window(name, self.instance)


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description="在 Windows 交互会话中显示本机监测托盘")
    add_db_argument(parser)
    parser.add_argument("--port", type=port_number, default=PORT, help="本机网页端口")
    parser.add_argument("--with-web", action="store_true", help="同时运行本机网页")
    parser.add_argument("--quiet-baseline", action="store_true", help="以静默模式启动")
    args = parser.parse_args(argv)
    if args.port == 0 and not args.with_web:
        parser.error("自动分配端口须与 --with-web 一起使用")
    return args


def main(argv=None):
    args = parse_args(argv)
    if os.name != "nt":
        LOG.error("托盘仅在 Windows 交互会话中运行")
        return 1
    reader = StorageReader(args.db)
    state_path = reader.path.with_name(reader.path.name + ".tray-state.local.json")
    web = background_web(args.db, args.port) if args.with_web else nullcontext(f"http://{HOST}:{args.port}/")
    try:
        with web as url:
            tray = Win32Tray(url)
            with tray.instance_lock(reader.path):
                poller = AlertPoller(reader, tray, quiet=args.quiet_baseline, state_path=state_path)
                if args.with_web:
                    print(url, flush=True)
                tray.run(poller, 2000)
    except KeyboardInterrupt:
        pass
    except (OSError, ValueError) as exc:
        LOG.error("托盘启动或运行失败：%s", exc)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
