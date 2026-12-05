#include "secret_clipboard.h"

#include <iostream>
#include <stdexcept>

namespace {
void Require(bool condition, const char* message) {
  if (!condition) throw std::runtime_error(message);
}

bool Excluded(UINT format) {
  const HANDLE handle = GetClipboardData(format);
  if (!handle || GlobalSize(handle) < sizeof(DWORD)) return false;
  const auto* value = static_cast<const DWORD*>(GlobalLock(handle));
  if (!value) return false;
  const bool excluded = *value == 0;
  GlobalUnlock(handle);
  return excluded;
}

void CheckClipboard(HWND window, const wchar_t* expected, bool check_flags = false) {
  Require(OpenClipboard(window), "cannot open isolated clipboard");
  const HANDLE handle = GetClipboardData(CF_UNICODETEXT);
  bool matches = !handle && !expected;
  if (handle && expected) {
    const auto* value = static_cast<const wchar_t*>(GlobalLock(handle));
    matches = value && std::wstring(value) == expected;
    if (value) GlobalUnlock(handle);
  }
  const bool flags = !check_flags ||
      (Excluded(RegisterClipboardFormatW(L"CanIncludeInClipboardHistory")) &&
       Excluded(RegisterClipboardFormatW(L"CanUploadToCloudClipboard")));
  CloseClipboard();
  Require(matches, "unexpected text in isolated clipboard");
  Require(flags, "clipboard history or cloud exclusion missing");
}

void DispatchTimer(HWND owner, SecretClipboard& clipboard) {
  const ULONGLONG deadline = GetTickCount64() + 3000;
  while (GetTickCount64() < deadline) {
    MSG message;
    if (PeekMessageW(&message, owner, WM_TIMER, WM_TIMER, PM_REMOVE) &&
        clipboard.OnTimer(owner, message.wParam)) return;
    Sleep(10);
  }
  throw std::runtime_error("clipboard native timer did not fire");
}

bool CopyWhenAvailable(SecretClipboard& clipboard, HWND owner, const char* text,
                       UINT timeout_ms, HWND expected_owner) {
  for (int attempt = 0; attempt < 30; ++attempt) {
    if (clipboard.Copy(owner, text, timeout_ms, expected_owner)) return true;
    Sleep(20);
  }
  return false;
}
}  // namespace

int main(int argc, char** argv) {
  const bool empty_clipboard = argc == 2 && std::string(argv[1]) == "--empty-clipboard";
  // The host user's clipboard belongs to a different window station.
  if (!empty_clipboard) {
    const std::wstring name = L"KotoVaultClipboardTest-" + std::to_wstring(GetCurrentProcessId());
    const DWORD access = WINSTA_ACCESSCLIPBOARD | WINSTA_CREATEDESKTOP |
                         WINSTA_ACCESSGLOBALATOMS | WINSTA_READATTRIBUTES |
                         WINSTA_ENUMDESKTOPS | WINSTA_WRITEATTRIBUTES;
    const HWINSTA station = CreateWindowStationW(name.c_str(), 0, access, nullptr);
    if (!station || !SetProcessWindowStation(station) || GetProcessWindowStation() != station) {
      std::cerr << "Could not isolate the test clipboard: " << GetLastError() << '\n';
      return 1;
    }
    const HDESK desktop = CreateDesktopW(L"ClipboardProbe", nullptr, nullptr, 0, GENERIC_ALL, nullptr);
    if (!desktop || !SetThreadDesktop(desktop)) {
      std::cerr << "Could not create the isolated test desktop: " << GetLastError() << '\n';
      return 1;
    }
  }
  try {
    const HWND owner = CreateWindowExW(0, L"STATIC", L"Owner", WS_POPUP,
                                       0, 0, 1, 1, nullptr, nullptr, nullptr, nullptr);
    const HWND other = CreateWindowExW(0, L"STATIC", L"Replacement", WS_POPUP,
                                       0, 0, 1, 1, nullptr, nullptr, nullptr, nullptr);
    Require(owner && other, "could not create isolated clipboard windows");
    SecretClipboard clipboard, replacement;
    Require(CopyWhenAvailable(clipboard, owner,
                              "synthetic \xCE\xB1\r\n\r\n  indented  \n\tlast\n",
                              300, nullptr),
            "clipboard is not empty or protected copy failed");
    CheckClipboard(owner, L"synthetic \u03B1\r\n\r\n  indented  \n\tlast\n", true);
    DispatchTimer(owner, clipboard);
    CheckClipboard(owner, nullptr);
    Require(CopyWhenAvailable(clipboard, owner, "synthetic lock", 10000, nullptr),
            "copy before lock failed");
    clipboard.ClearOwned(owner);
    CheckClipboard(owner, nullptr);
    Require(CopyWhenAvailable(clipboard, owner, "equal text", 300, nullptr),
            "copy before replacement failed");
    Require(CopyWhenAvailable(replacement, other, "equal text", 10000, owner),
            "replacement failed");
    DispatchTimer(owner, clipboard);
    clipboard.ClearOwned(owner);
    CheckClipboard(other, L"equal text");
    replacement.ClearOwned(other);
    DestroyWindow(other);
    DestroyWindow(owner);
    std::cout << "PASS: Windows history and cloud exclusion, timer, lock, and replacement\n";
  } catch (const std::exception& error) {
    std::cerr << error.what() << " (" << GetLastError() << ")\n";
    return 1;
  }
}
