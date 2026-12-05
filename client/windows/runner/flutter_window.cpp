#include "flutter_window.h"

#include <dwmapi.h>
#include <wtsapi32.h>
#include <optional>

#include "flutter/generated_plugin_registrant.h"

FlutterWindow::FlutterWindow(const flutter::DartProject& project)
    : project_(project) {}

FlutterWindow::~FlutterWindow() {}

bool FlutterWindow::OnCreate() {
  if (!Win32Window::OnCreate()) {
    return false;
  }

  RECT frame = GetClientArea();

  // The size here must match the window dimensions to avoid unnecessary surface
  // creation / destruction in the startup path.
  flutter_controller_ = std::make_unique<flutter::FlutterViewController>(
      frame.right - frame.left, frame.bottom - frame.top, project_);
  // Ensure that basic setup of the controller was successful.
  if (!flutter_controller_->engine() || !flutter_controller_->view()) {
    return false;
  }
  RegisterPlugins(flutter_controller_->engine());
  session_notifications_registered_ =
      WTSRegisterSessionNotification(GetHandle(), NOTIFY_FOR_THIS_SESSION);
  if (!session_notifications_registered_) {
    return false;
  }
  lifecycle_channel_ =
      std::make_unique<flutter::MethodChannel<flutter::EncodableValue>>(
          flutter_controller_->engine()->messenger(), "kotovault/lifecycle",
          &flutter::StandardMethodCodec::GetInstance());
  SetChildContent(flutter_controller_->view()->GetNativeWindow());
  clipboard_channel_ =
      std::make_unique<flutter::MethodChannel<flutter::EncodableValue>>(
          flutter_controller_->engine()->messenger(), "kotovault/secret_clipboard",
          &flutter::StandardMethodCodec::GetInstance());
  clipboard_channel_->SetMethodCallHandler(
      [this](const auto& call, auto result) {
        if (call.method_name() == "clear") {
          clipboard_.ClearOwned(GetHandle());
          result->Success();
          return;
        }
        if (call.method_name() != "copy") {
          result->NotImplemented();
          return;
        }
        const auto* args = call.arguments()
                               ? std::get_if<flutter::EncodableMap>(call.arguments())
                               : nullptr;
        if (!args) {
          result->Error("invalid_arguments");
          return;
        }
        const auto text_arg = args->find(flutter::EncodableValue("text"));
        const auto timeout_arg = args->find(flutter::EncodableValue("timeoutMs"));
        const auto* text = text_arg == args->end() ? nullptr :
            std::get_if<std::string>(&text_arg->second);
        const auto* timeout = timeout_arg == args->end() ? nullptr :
            std::get_if<int32_t>(&timeout_arg->second);
        if (!text || !timeout || *timeout <= 0 || *timeout > 30000 ||
            !clipboard_.Copy(GetHandle(), *text, static_cast<UINT>(*timeout))) {
          result->Error("clipboard_unavailable");
          return;
        }
        result->Success();
      });
  capture_channel_ =
      std::make_unique<flutter::MethodChannel<flutter::EncodableValue>>(
          flutter_controller_->engine()->messenger(),
          "kotovault/window_capture", &flutter::StandardMethodCodec::GetInstance());
  capture_channel_->SetMethodCallHandler(
      [this](const auto& call, auto result) {
        if (call.method_name() != "setExcluded") {
          result->NotImplemented();
          return;
        }
        const auto* excluded = call.arguments()
                                   ? std::get_if<bool>(call.arguments())
                                   : nullptr;
        if (excluded == nullptr) {
          result->Error("invalid_arguments");
          return;
        }
        // Let the desktop compositor finish pending updates before allowing
        // captures again. Dart has already removed the secret from its view.
        if (!*excluded && FAILED(DwmFlush())) {
          result->Error("compositor_unavailable");
          return;
        }
        const DWORD requested = *excluded ? WDA_EXCLUDEFROMCAPTURE : WDA_NONE;
        DWORD actual = WDA_NONE;
        if (!SetWindowDisplayAffinity(GetHandle(), requested) ||
            !GetWindowDisplayAffinity(GetHandle(), &actual) ||
            actual != requested || (*excluded && FAILED(DwmFlush()))) {
          result->Error("display_affinity_unavailable");
          return;
        }
        result->Success();
      });

  flutter_controller_->engine()->SetNextFrameCallback([&]() {
    this->Show();
  });

  // Flutter can complete the first frame before the "show window" callback is
  // registered. The following call ensures a frame is pending to ensure the
  // window is shown. It is a no-op if the first frame hasn't completed yet.
  flutter_controller_->ForceRedraw();

  return true;
}

void FlutterWindow::OnDestroy() {
  if (GetHandle()) clipboard_.ClearOwned(GetHandle());
  clipboard_channel_.reset();
  if (session_notifications_registered_) {
    WTSUnRegisterSessionNotification(GetHandle());
    session_notifications_registered_ = false;
  }
  lifecycle_channel_.reset();
  capture_channel_.reset();
  if (flutter_controller_) {
    flutter_controller_ = nullptr;
  }

  Win32Window::OnDestroy();
}

LRESULT
FlutterWindow::MessageHandler(HWND hwnd, UINT const message,
                              WPARAM const wparam,
                              LPARAM const lparam) noexcept {
  if (message == WM_TIMER && clipboard_.OnTimer(hwnd, wparam)) return 0;
  if (message == WM_DESTROY) clipboard_.ClearOwned(hwnd);
  if (message == WM_DESTROY && session_notifications_registered_) {
    WTSUnRegisterSessionNotification(hwnd);
    session_notifications_registered_ = false;
  }
  if (lifecycle_channel_) {
    if (message == WM_WTSSESSION_CHANGE && wparam == WTS_SESSION_LOCK) {
      clipboard_.ClearOwned(hwnd);
      lifecycle_channel_->InvokeMethod("sessionLocked", nullptr);
      return 0;
    }
    if (message == WM_POWERBROADCAST &&
        (wparam == PBT_APMSUSPEND || wparam == PBT_APMRESUMEAUTOMATIC)) {
      clipboard_.ClearOwned(hwnd);
      lifecycle_channel_->InvokeMethod("sleep", nullptr);
      return TRUE;
    }
  }
  // Give Flutter, including plugins, an opportunity to handle window messages.
  if (flutter_controller_) {
    std::optional<LRESULT> result =
        flutter_controller_->HandleTopLevelWindowProc(hwnd, message, wparam,
                                                      lparam);
    if (result) {
      return *result;
    }
  }

  switch (message) {
    case WM_FONTCHANGE:
      flutter_controller_->engine()->ReloadSystemFonts();
      break;
  }

  return Win32Window::MessageHandler(hwnd, message, wparam, lparam);
}
