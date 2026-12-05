#include "secret_clipboard.h"

#include <cstring>
#include <memory>

namespace {
class ClipboardSession {
 public:
  explicit ClipboardSession(HWND window) : open_(OpenClipboard(window)) {}
  ~ClipboardSession() { if (open_) CloseClipboard(); }
  explicit operator bool() const { return open_ != FALSE; }
 private:
  BOOL open_;
};

struct GlobalDeleter {
  void operator()(void* value) const { GlobalFree(value); }
};
using ClipboardMemory = std::unique_ptr<void, GlobalDeleter>;

ClipboardMemory CopyMemoryToClipboardBuffer(const void* value, size_t size) {
  ClipboardMemory buffer(GlobalAlloc(GMEM_MOVEABLE, size));
  if (!buffer) return nullptr;
  void* data = GlobalLock(buffer.get());
  if (!data) return nullptr;
  std::memcpy(data, value, size);
  GlobalUnlock(buffer.get());
  return buffer;
}

bool Publish(UINT format, ClipboardMemory& buffer) {
  if (!SetClipboardData(format, buffer.get())) return false;
  buffer.release();
  return true;
}

UINT MarkerFormat() { return RegisterClipboardFormatW(L"KotoVault.SecretOwner"); }
}  // namespace

bool SecretClipboard::Copy(HWND window, const std::string& text, UINT timeout_ms,
                           std::optional<HWND> expected_owner) {
  if (text.empty() || text.size() > 64 * 1024 ||
      text.find('\0') != std::string::npos) return false;
  const int count = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text.data(),
                                        static_cast<int>(text.size()), nullptr, 0);
  if (count <= 0) return false;
  std::wstring wide(static_cast<size_t>(count), L'\0');
  if (!MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text.data(),
                          static_cast<int>(text.size()), wide.data(), count)) return false;
  const UINT marker_format = MarkerFormat();
  const UINT history_format = RegisterClipboardFormatW(L"CanIncludeInClipboardHistory");
  const UINT cloud_format = RegisterClipboardFormatW(L"CanUploadToCloudClipboard");
  GUID marker;
  if (!marker_format || !history_format || !cloud_format ||
      FAILED(CoCreateGuid(&marker))) return false;
  const DWORD no = 0;
  auto history = CopyMemoryToClipboardBuffer(&no, sizeof(no));
  auto cloud = CopyMemoryToClipboardBuffer(&no, sizeof(no));
  auto ownership = CopyMemoryToClipboardBuffer(&marker, sizeof(marker));
  auto plaintext = CopyMemoryToClipboardBuffer(wide.c_str(), (wide.size() + 1) * sizeof(wchar_t));
  SecureZeroMemory(wide.data(), wide.size() * sizeof(wchar_t));
  if (!history || !cloud || !ownership || !plaintext) return false;

  ClipboardSession clipboard(window);
  if (!clipboard) return false;
  if (expected_owner &&
      (*expected_owner ? GetClipboardOwner() != *expected_owner :
                         CountClipboardFormats() != 0)) return false;
  if (!EmptyClipboard()) return false;
  if (!Publish(history_format, history) || !Publish(cloud_format, cloud) ||
      !Publish(marker_format, ownership) || !Publish(CF_UNICODETEXT, plaintext) ||
      !SetTimer(window, timer_id(), timeout_ms, nullptr)) {
    EmptyClipboard();
    return false;
  }
  marker_ = marker;
  clear_due_ = GetTickCount64() + timeout_ms;
  owned_ = true;
  return true;
}

void SecretClipboard::ClearOwned(HWND window) {
  if (!owned_) return;
  clear_due_ = GetTickCount64();
  ClipboardSession clipboard(window);
  if (!clipboard) {
    SetTimer(window, timer_id(), 250, nullptr);
    return;
  }
  if (GetClipboardOwner() == window) {
    const HANDLE handle = GetClipboardData(MarkerFormat());
    if (handle && GlobalSize(handle) >= sizeof(marker_)) {
      const void* data = GlobalLock(handle);
      if (!data) {
        SetTimer(window, timer_id(), 250, nullptr);
        return;
      }
      const bool matches = std::memcmp(data, &marker_, sizeof(marker_)) == 0;
      GlobalUnlock(handle);
      if (matches && !EmptyClipboard()) {
        SetTimer(window, timer_id(), 250, nullptr);
        return;
      }
    }
  }
  KillTimer(window, timer_id());
  owned_ = false;
}

bool SecretClipboard::OnTimer(HWND window, WPARAM timer) {
  if (timer != timer_id()) return false;
  if (owned_ && GetTickCount64() >= clear_due_) ClearOwned(window);
  return true;
}
