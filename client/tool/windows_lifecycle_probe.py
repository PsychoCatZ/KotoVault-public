"""Send a lifecycle test message to the specified Flutter test process only."""
import ctypes
import sys
from ctypes import wintypes


user = ctypes.WinDLL("user32", use_last_error=True)
pid, event = int(sys.argv[1]), sys.argv[2]
message, parameter = {
    "lock": (0x02B1, 0x7),  # WM_WTSSESSION_CHANGE / WTS_SESSION_LOCK
    "suspend": (0x0218, 0x4),  # WM_POWERBROADCAST / PBT_APMSUSPEND
    "resume": (0x0218, 0x12),  # WM_POWERBROADCAST / PBT_APMRESUMEAUTOMATIC
}[event]
is_visible = user.IsWindowVisible
is_visible.argtypes = [wintypes.HWND]
get_pid = user.GetWindowThreadProcessId
get_pid.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
callback = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
windows = []


@callback
def collect(hwnd, _):
    owner = wintypes.DWORD()
    get_pid(hwnd, ctypes.byref(owner))
    if owner.value == pid and is_visible(hwnd):
        windows.append(hwnd)
    return True


user.EnumWindows.argtypes = [callback, wintypes.LPARAM]
user.EnumWindows(collect, 0)
if len(windows) != 1:
    raise SystemExit("Expected one visible test window")
send = user.SendMessageTimeoutW
send.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM,
                 wintypes.UINT, wintypes.UINT, ctypes.POINTER(ctypes.c_size_t)]
send.restype = wintypes.LPARAM
result = ctypes.c_size_t()
if not send(windows[0], message, parameter, 0, 0x2, 4000, ctypes.byref(result)):
    raise ctypes.WinError(ctypes.get_last_error())
