#ifndef RUNNER_SECRET_CLIPBOARD_H_
#define RUNNER_SECRET_CLIPBOARD_H_

#include <windows.h>
#include <objbase.h>
#include <optional>
#include <string>

class SecretClipboard {
 public:
  bool Copy(HWND window, const std::string& text, UINT timeout_ms,
            std::optional<HWND> expected_owner = std::nullopt);
  void ClearOwned(HWND window);
  bool OnTimer(HWND window, WPARAM timer);

 private:
  UINT_PTR timer_id() const { return reinterpret_cast<UINT_PTR>(this); }
  GUID marker_{};
  ULONGLONG clear_due_ = 0;
  bool owned_ = false;
};

#endif
