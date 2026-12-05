"""Sample a public test marker in an actual Windows desktop capture."""
import ctypes
import sys
import time
from ctypes import wintypes


def bind(dll, name, args, result):
    function = getattr(dll, name)
    function.argtypes, function.restype = args, result
    return function


ptr = ctypes.c_void_p
integer = ctypes.c_int
user = ctypes.WinDLL("user32", use_last_error=True)
gdi = ctypes.WinDLL("gdi32", use_last_error=True)
bind(user, "SetProcessDpiAwarenessContext", [ptr], wintypes.BOOL)(-4)
pid, mode = int(sys.argv[1]), sys.argv[2]
excluded = mode == "excluded"
enum_proc = ctypes.WINFUNCTYPE(wintypes.BOOL, ptr, wintypes.LPARAM)
get_pid = bind(user, "GetWindowThreadProcessId", [ptr, ctypes.POINTER(wintypes.DWORD)], wintypes.DWORD)
visible = bind(user, "IsWindowVisible", [ptr], wintypes.BOOL)
handles = []


@enum_proc
def collect(hwnd, _):
    owner = wintypes.DWORD()
    get_pid(hwnd, ctypes.byref(owner))
    if owner.value == pid and visible(hwnd):
        handles.append(hwnd)
    return True


bind(user, "EnumWindows", [enum_proc, wintypes.LPARAM], wintypes.BOOL)(collect, 0)
if len(handles) != 1:
    raise SystemExit("Expected one visible Flutter top-level window")
hwnd = handles[0]
affinity = wintypes.DWORD()
get_affinity = bind(user, "GetWindowDisplayAffinity", [ptr, ctypes.POINTER(wintypes.DWORD)], wintypes.BOOL)
if not get_affinity(hwnd, ctypes.byref(affinity)) or affinity.value != (0x11 if excluded else 0):
    raise SystemExit(f"Unexpected Window Display Affinity: {affinity.value:#x}")

point = wintypes.POINT(int(sys.argv[3]), int(sys.argv[4]))
if not bind(user, "ClientToScreen", [ptr, ctypes.POINTER(wintypes.POINT)], wintypes.BOOL)(
    hwnd, ctypes.byref(point)
):
    raise SystemExit("Cannot locate the test marker")
screen = bind(user, "GetDC", [ptr], ptr)(None)
memory = bind(gdi, "CreateCompatibleDC", [ptr], ptr)(screen)
bitmap = bind(gdi, "CreateCompatibleBitmap", [ptr, integer, integer], ptr)(screen, 1, 1)
select = bind(gdi, "SelectObject", [ptr, ptr], ptr)
old = select(memory, bitmap)
set_z = bind(user, "SetWindowPos", [ptr, ptr, integer, integer, integer, integer, wintypes.UINT],
             wintypes.BOOL)
flags = 0x13  # Do not move, resize or activate the window.
try:
    if mode == "visible-first" and not set_z(hwnd, -1, 0, 0, 0, 0, flags):
        raise SystemExit("Cannot bring the test window above occluding windows")
    time.sleep(0.15)
    bitblt = bind(
        gdi, "BitBlt", [ptr, integer, integer, integer, integer, ptr, integer, integer, wintypes.DWORD],
        wintypes.BOOL,
    )
    if not bitblt(memory, 0, 0, 1, 1, screen, point.x, point.y, 0x40CC0020):
        raise SystemExit("Desktop capture failed")
    pixel = bind(gdi, "GetPixel", [ptr, integer, integer], wintypes.DWORD)(memory, 0, 0)
    if pixel == 0xFFFFFFFF or (pixel == 0xA915ED) == excluded:
        raise SystemExit(f"Unexpected captured marker pixel: {pixel:#x}")
finally:
    if mode == "visible-last":
        set_z(hwnd, -2, 0, 0, 0, 0, flags)
    select(memory, old)
    bind(gdi, "DeleteObject", [ptr], wintypes.BOOL)(bitmap)
    bind(gdi, "DeleteDC", [ptr], wintypes.BOOL)(memory)
    bind(user, "ReleaseDC", [ptr, ptr], integer)(None, screen)

print(f"PASS: desktop capture marker {'excluded' if excluded else 'visible'}")
