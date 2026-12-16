import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data' show BytesBuilder;

import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';
import 'package:sodium/sodium_sumo.dart';

import 'vault.dart';

Future<void> main() async {
  WidgetsFlutterBinding.ensureInitialized();
  try {
    final sodium = await SodiumSumoInit.init();
    runApp(KotoVaultApp(client: VaultClient(sodium, standUrls, standVaultId)));
  } catch (_) {
    runApp(
      const MaterialApp(
        home: Scaffold(
          body: Center(
            child: Text(
              'Не удалось подключить локальный стенд KotoVault. Проверь параметры запуска.',
            ),
          ),
        ),
      ),
    );
  }
}

class KotoVaultApp extends StatefulWidget {
  const KotoVaultApp({
    super.key,
    required this.client,
    this.idleTimeout = const Duration(minutes: 5),
    this.clipboardLifetime = const Duration(seconds: 30),
  });
  final VaultClient client;
  final Duration idleTimeout;
  final Duration clipboardLifetime;

  @override
  State<KotoVaultApp> createState() => _KotoVaultAppState();
}

class _KotoVaultAppState extends State<KotoVaultApp>
    with WidgetsBindingObserver {
  static const _capture = MethodChannel('kotovault/window_capture');
  static const _lifecycle = MethodChannel('kotovault/lifecycle');
  static const _clipboard = MethodChannel('kotovault/secret_clipboard');
  static const _biometrics = MethodChannel('kotovault/rehearsal_biometrics');
  bool _biometricAvailable = false;
  bool _biometricReady = false;
  Uint8List? _biometricEnrollmentPhrase;
  bool _clipboardUsed = false;
  final _pass = TextEditingController();
  final _newMaster = TextEditingController();
  final _confirmMaster = TextEditingController();
  final _title = TextEditingController();
  final _project = TextEditingController();
  final _content = TextEditingController();
  final _query = TextEditingController();
  bool _busy = false;
  bool _stale = false;
  bool _recovering = false;
  VaultSetup? _setup;
  bool _changingMaster = false;
  bool _confirmSetup = false;
  bool _captureExcluded = false;
  String? _status;
  String? _selected;
  VaultRecord? _editing;
  VaultRecord? _conflict;
  DialogRoute<bool>? _deleteDialog;
  Timer? _idleTimer;
  Timer? _refreshTimer;
  bool _refreshing = false;
  DateTime? _idleDeadline;
  int _uiEpoch = 0;

  VaultClient get _client => widget.client;

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
    HardwareKeyboard.instance.addHandler(_keyboardActivity);
    if (Platform.isWindows || Platform.isAndroid) {
      _lifecycle.setMethodCallHandler(_handleNativeLifecycle);
    }
    _recordActivity();
    _scheduleRefresh();
    if (Platform.isAndroid &&
        (rehearsalProfile ||
            (pilotProfile &&
                const bool.fromEnvironment('KOTO_PILOT_BIOMETRICS')))) {
      unawaited(_checkBiometricAvailability());
    }
  }

  Future<void> _checkBiometricAvailability() async {
    try {
      final status = await _biometrics.invokeMapMethod<String, bool>('status');
      if (mounted) {
        setState(() {
          _biometricAvailable = status?['available'] == true;
          _biometricReady = status?['ready'] == true;
        });
      }
    } on PlatformException {
      // Password unlock remains available.
    } on MissingPluginException {
      // Older Android versions have no rehearsal channel.
    }
  }

  void _clearBiometricEnrollment() {
    final phrase = _biometricEnrollmentPhrase;
    phrase?.fillRange(0, phrase.length, 0);
    _biometricEnrollmentPhrase = null;
  }

  Future<void> _forgetBiometrics() async {
    _biometricReady = false;
    try {
      await _biometrics.invokeMethod<void>('clear');
    } on PlatformException {
      throw const VaultException('Не удалось удалить настройку отпечатка.');
    }
  }

  Future<void> _startBiometricEnrollment(String phrase) async {
    final epoch = _uiEpoch;
    await _client.login(phrase);
    if (mounted && epoch == _uiEpoch && !_client.needsSetup) {
      _biometricEnrollmentPhrase = Uint8List.fromList(utf8.encode(phrase));
    }
  }

  Future<void> _enableBiometricUnlock(String password) async {
    final epoch = _uiEpoch;
    await _client.unlock(
      password,
      enrollBiometric: (key) async {
        final phrase = _biometricEnrollmentPhrase;
        if (phrase == null) return;
        final payload =
            (BytesBuilder(copy: false)
                  ..add(key)
                  ..add(phrase))
                .takeBytes();
        _clearBiometricEnrollment();
        try {
          _biometricReady = false;
          await _biometrics.invokeMethod<void>('enroll', payload);
          if (mounted && epoch == _uiEpoch) _biometricReady = true;
        } on PlatformException {
          throw const VaultException(
            'Отпечаток не включён. Мастер-пароль доступен.',
          );
        } finally {
          payload.fillRange(0, payload.length, 0);
        }
      },
    );
  }

  Future<void> _unlockWithBiometrics() async {
    final epoch = _uiEpoch;
    Uint8List? payload;
    try {
      payload = await _biometrics.invokeMethod<Uint8List>('open');
      if (!mounted || epoch != _uiEpoch) return;
      if (payload == null || payload.length <= 32) {
        throw const FormatException('Invalid biometric session');
      }
      await _client.unlockWithBiometric(
        utf8.decode(Uint8List.sublistView(payload, 32)),
        Uint8List.sublistView(payload, 0, 32),
      );
    } on PlatformException catch (error) {
      if (error.code == 'biometric_cancelled') return;
      if (epoch == _uiEpoch) await _forgetBiometrics();
      throw const VaultException(
        'Отпечаток недоступен. Войди обычным способом.',
      );
    } on VaultUnavailable {
      rethrow;
    } on VaultTlsException {
      rethrow;
    } catch (_) {
      if (epoch == _uiEpoch) await _forgetBiometrics();
      throw const VaultException(
        'Быстрый вход завершён. Войди обычным способом.',
      );
    } finally {
      payload?.fillRange(0, payload.length, 0);
    }
  }

  void _scheduleRefresh() {
    if (!_client.unlocked || _refreshTimer != null) return;
    _refreshTimer = Timer.periodic(const Duration(seconds: 3), (_) {
      if (!_busy && !_refreshing) unawaited(_autoRefresh());
    });
  }

  Future<void> _autoRefresh() async {
    final epoch = _uiEpoch;
    _refreshing = true;
    try {
      final changed = await _client.refreshIfChanged();
      if (mounted && epoch == _uiEpoch && (changed || _stale)) {
        setState(() {
          _stale = false;
          if (_selected != null &&
              !_client.records.any((record) => record.id == _selected)) {
            _selected = null;
          }
        });
      }
    } catch (_) {
      if (mounted && epoch == _uiEpoch && !_stale) {
        setState(() => _stale = true);
      }
    } finally {
      if (epoch == _uiEpoch) _refreshing = false;
    }
  }

  bool _keyboardActivity(KeyEvent event) {
    _recordActivity();
    return false;
  }

  void _recordActivity() {
    if (!_client.signedIn) return;
    final now = DateTime.now();
    final previous = _idleDeadline;
    if (previous != null && !now.isBefore(previous)) {
      _idleExpired();
      return;
    }
    _idleTimer?.cancel();
    _idleDeadline = now.add(widget.idleTimeout);
    _idleTimer = Timer(widget.idleTimeout, _idleExpired);
  }

  void _idleExpired() {
    if (mounted && _client.signedIn) {
      unawaited(_lockVault(inactive: true));
    }
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    if (Platform.isAndroid &&
        (state == AppLifecycleState.hidden ||
            state == AppLifecycleState.paused)) {
      _systemLock('Заблокировано при уходе приложения в фон.');
      return;
    }
    final deadline = _idleDeadline;
    if (state == AppLifecycleState.resumed &&
        deadline != null &&
        !DateTime.now().isBefore(deadline)) {
      _idleExpired();
    }
  }

  Future<void> _handleNativeLifecycle(MethodCall call) async {
    switch (call.method) {
      case 'backgrounded':
        _systemLock('Заблокировано при уходе приложения в фон.');
      case 'sessionLocked':
        _systemLock('Заблокировано при блокировке сеанса Windows.');
      case 'sleep':
        _systemLock('Заблокировано при переходе Windows в режим сна.');
      default:
        throw MissingPluginException('Unknown lifecycle event');
    }
  }

  void _systemLock(String reason) {
    if (mounted && (_client.signedIn || _busy)) {
      unawaited(_lockVault(reason: reason));
    }
  }

  Future<void> _act(
    Future<void> Function() work, {
    String? success,
    String? pending,
    String unconfirmed = 'Сохранение не подтверждено.',
  }) async {
    final epoch = _uiEpoch;
    setState(() {
      _busy = true;
      _status = pending;
    });
    try {
      await work();
      if (!mounted || epoch != _uiEpoch) return;
      _stale = false;
      _status = success;
    } on VaultEditConflict catch (error) {
      if (!mounted || epoch != _uiEpoch) return;
      _conflict = error.latest;
      _stale = false;
      _status = error.message;
    } on VaultException catch (error) {
      if (!mounted || epoch != _uiEpoch) return;
      if (error is VaultUnavailable || error is VaultTlsException) {
        _stale = true;
      }
      _status = pending == null
          ? error.message
          : '$unconfirmed ${error.message}';
    } catch (_) {
      if (!mounted || epoch != _uiEpoch) return;
      _status = pending != null
          ? unconfirmed == 'Сохранение не подтверждено.'
                ? '$unconfirmed Черновик остался в форме.'
                : unconfirmed
          : _client.signedIn
          ? 'Не удалось открыть хранилище.'
          : 'Нет связи со стендом.';
    } finally {
      if (mounted && epoch == _uiEpoch) {
        setState(() => _busy = false);
        if (_idleTimer == null) _recordActivity();
        _scheduleRefresh();
      }
    }
  }

  Future<void> _setCaptureExcluded(bool excluded) async {
    if (!Platform.isWindows || _captureExcluded == excluded) return;
    try {
      await _capture.invokeMethod<void>('setExcluded', excluded);
      _captureExcluded = excluded;
    } on PlatformException {
      throw VaultException(
        excluded
            ? 'Windows не удалось защитить окно. Ключ скрыт.'
            : 'Windows не удалось вернуть захват окна. Ключ скрыт.',
      );
    } on MissingPluginException {
      throw const VaultException('Защита окна недоступна. Ключ скрыт.');
    }
  }

  Future<void> _allowCaptureAfterRedraw() async {
    if (!_captureExcluded) return;
    await WidgetsBinding.instance.endOfFrame;
    await WidgetsBinding.instance.endOfFrame;
    if (mounted) await _setCaptureExcluded(false);
  }

  void _lock() => unawaited(_lockVault());

  Future<void> _copySecret(String secret) async {
    _clipboardUsed = true;
    try {
      await _clipboard.invokeMethod<void>('copy', {
        'text': secret,
        'timeoutMs': widget.clipboardLifetime.inMilliseconds,
      });
    } on PlatformException {
      throw const VaultException('Не удалось безопасно скопировать секрет.');
    } on MissingPluginException {
      throw const VaultException('Защищённое копирование недоступно.');
    }
  }

  Future<bool> _clearClipboard() async {
    if (!_clipboardUsed) return true;
    try {
      await _clipboard.invokeMethod<void>('clear');
      return true;
    } on PlatformException {
      return false;
    } on MissingPluginException {
      return false;
    }
  }

  Future<void> _lockVault({bool inactive = false, String? reason}) async {
    final epoch = ++_uiEpoch;
    _clearBiometricEnrollment();
    _refreshTimer?.cancel();
    _refreshTimer = null;
    _refreshing = false;
    _idleTimer?.cancel();
    _idleTimer = null;
    _idleDeadline = null;
    final pending = switch (_status) {
      'Сохраняется' => 'Сохранение не подтверждено.',
      'Удаляется' => 'Удаление не подтверждено.',
      _ => null,
    };
    final dialog = _deleteDialog;
    _deleteDialog = null;
    if (dialog != null && dialog.isActive) {
      dialog.navigator?.removeRoute(dialog, false);
    }
    setState(() {
      _client.lock();
      _pass.clear();
      _newMaster.clear();
      _confirmMaster.clear();
      _recovering = false;
      _setup = null;
      _changingMaster = false;
      _confirmSetup = false;
      _title.clear();
      _project.clear();
      _content.clear();
      _query.clear();
      _selected = null;
      _editing = null;
      _conflict = null;
      _stale = false;
      _busy = _captureExcluded || _clipboardUsed;
      final message = inactive ? 'Заблокировано по бездействию.' : reason;
      _status = pending != null && message != null
          ? '$message $pending'
          : message;
    });
    try {
      if (!await _clearClipboard() && mounted && epoch == _uiEpoch) {
        setState(
          () => _status = 'Хранилище закрыто. Очистка буфера не подтверждена.',
        );
      }
      await _allowCaptureAfterRedraw();
    } on VaultException catch (error) {
      if (mounted && epoch == _uiEpoch) setState(() => _status = error.message);
    } finally {
      if (mounted && epoch == _uiEpoch) setState(() => _busy = false);
    }
  }

  void _edit(VaultRecord record) {
    _editing = record;
    _conflict = null;
    _title.text = record.entry.title;
    _project.text = record.entry.project;
    _content.text = record.entry.content;
  }

  Future<void> _confirmDelete(BuildContext context, VaultRecord record) async {
    if (_deleteDialog != null || _busy) return;
    final epoch = _uiEpoch;
    final route = DialogRoute<bool>(
      context: context,
      builder: (context) => AlertDialog(
        title: const Text('Удалить запись?'),
        content: Text(record.entry.title),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(context, false),
            child: const Text('Отмена'),
          ),
          FilledButton(
            onPressed: () => Navigator.pop(context, true),
            child: const Text('Удалить'),
          ),
        ],
      ),
    );
    _deleteDialog = route;
    final confirmed = await Navigator.of(
      context,
      rootNavigator: true,
    ).push(route);
    if (identical(_deleteDialog, route)) _deleteDialog = null;
    if (!mounted ||
        epoch != _uiEpoch ||
        !_client.unlocked ||
        confirmed != true) {
      return;
    }
    await _act(
      () async {
        await _client.delete(record);
        if (_selected == record.id) _selected = null;
      },
      pending: 'Удаляется',
      success: 'Запись удалена.',
      unconfirmed: 'Удаление не подтверждено.',
    );
  }

  @override
  void dispose() {
    _clearBiometricEnrollment();
    _refreshTimer?.cancel();
    unawaited(_clearClipboard());
    _idleTimer?.cancel();
    HardwareKeyboard.instance.removeHandler(_keyboardActivity);
    WidgetsBinding.instance.removeObserver(this);
    if (Platform.isWindows || Platform.isAndroid) {
      _lifecycle.setMethodCallHandler(null);
    }
    _client.close();
    for (final controller in [
      _pass,
      _newMaster,
      _confirmMaster,
      _title,
      _project,
      _content,
      _query,
    ]) {
      controller.dispose();
    }
    super.dispose();
  }

  InputDecoration _field(String label) =>
      InputDecoration(labelText: label, border: const OutlineInputBorder());

  Widget _firstSetup() {
    final setup = _setup;
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        if (setup == null) ...[
          for (final (controller, label, key) in [
            if (_changingMaster)
              (_pass, 'Текущий мастер-пароль', 'current-master'),
            (
              _newMaster,
              _changingMaster ? 'Новый мастер-пароль' : 'Мастер-пароль',
              'setup-master',
            ),
            (_confirmMaster, 'Повтори мастер-пароль', 'setup-master-repeat'),
          ])
            Padding(
              padding: const EdgeInsets.only(bottom: 12),
              child: TextField(
                key: ValueKey(key),
                controller: controller,
                obscureText: true,
                autocorrect: false,
                enableSuggestions: false,
                autofillHints: const [],
                enabled: !_busy,
                decoration: _field(label),
              ),
            ),
          FilledButton(
            onPressed: _busy
                ? null
                : () {
                    final password = _newMaster.text;
                    if (password != _confirmMaster.text) {
                      setState(() => _status = 'Мастер-пароли не совпадают.');
                      return;
                    }
                    final current = _pass.text;
                    _pass.clear();
                    _newMaster.clear();
                    _confirmMaster.clear();
                    _act(() async {
                      final epoch = _uiEpoch;
                      final setup = _changingMaster
                          ? await _client.prepareMasterChange(current, password)
                          : _client.prepareSetup(password);
                      if (!mounted || epoch != _uiEpoch) return;
                      await _setCaptureExcluded(true);
                      if (mounted && epoch == _uiEpoch) _setup = setup;
                    });
                  },
            child: const Text('Выдать ключ восстановления'),
          ),
        ] else if (!_confirmSetup) ...[
          const Text(
            'Сохрани ключ восстановления отдельно от KotoVault. Он понадобится, если ты забудешь мастер-пароль.',
          ),
          const SizedBox(height: 12),
          Text(setup.recoveryKey, key: const ValueKey('issued-recovery-key')),
          const SizedBox(height: 12),
          if (Platform.isWindows) ...[
            OutlinedButton(
              onPressed: _busy
                  ? null
                  : () => _act(
                      () => _copySecret(setup.recoveryKey),
                      success: 'Ключ скопирован. Вставь его в защищённое место до очистки буфера.',
                    ),
              child: const Text('Скопировать ключ восстановления'),
            ),
            const SizedBox(height: 12),
          ],
          FilledButton(
            onPressed: _busy
                ? null
                : () => _act(() async {
                    setState(() => _confirmSetup = true);
                    await _allowCaptureAfterRedraw();
                  }),
            child: const Text('Скрыть ключ и подтвердить'),
          ),
        ] else ...[
          TextField(
            key: const ValueKey('setup-recovery-confirm'),
            controller: _pass,
            obscureText: true,
            autocorrect: false,
            enableSuggestions: false,
            autofillHints: const [],
            enabled: !_busy,
            decoration: _field('Введи ключ из сохранённой копии'),
          ),
          const SizedBox(height: 12),
          FilledButton(
            onPressed: _busy
                ? null
                : () {
                    final confirmation = _pass.text;
                    _pass.clear();
                    _act(() async {
                      if (_changingMaster) {
                        await _client.finishMasterChange(setup, confirmation);
                        await _lockVault(
                          reason:
                              'Мастер-пароль и ключ обновлены. Войди заново.',
                        );
                        return;
                      }
                      try {
                        await _client.finishSetup(setup, confirmation);
                      } finally {
                        if (!_client.needsSetup) {
                          _setup = null;
                          _confirmSetup = false;
                        }
                      }
                    }, success: 'Хранилище настроено. Введи мастер-пароль.');
                  },
            child: Text(
              _changingMaster ? 'Сменить мастер-пароль' : 'Завершить настройку',
            ),
          ),
          TextButton(
            onPressed: _busy
                ? null
                : () => _act(() async {
                    _pass.clear();
                    await _setCaptureExcluded(true);
                    _confirmSetup = false;
                  }),
            child: const Text('Показать ключ снова'),
          ),
        ],
        if (_changingMaster)
          TextButton(
            onPressed: _busy
                ? null
                : () => _act(() async {
                    setState(() {
                      _setup = null;
                      _confirmSetup = false;
                      _changingMaster = false;
                      _pass.clear();
                      _newMaster.clear();
                      _confirmMaster.clear();
                    });
                    await _clearClipboard();
                    await _allowCaptureAfterRedraw();
                  }),
            child: const Text('Отменить смену мастер-пароля'),
          ),
      ],
    );
  }

  Widget _login() => Column(
    crossAxisAlignment: CrossAxisAlignment.stretch,
    children: [
      TextField(
        key: const ValueKey('password'),
        controller: _pass,
        obscureText: true,
        autocorrect: false,
        autofillHints: const [],
        enableSuggestions: false,
        enabled: !_busy,
        decoration: _field(
          _recovering
              ? 'Ключ восстановления'
              : _client.signedIn
              ? 'Мастер-пароль'
              : 'Фраза входа',
        ),
      ),
      if (_recovering) ...[
        for (final (controller, label) in [
          (_newMaster, 'Новый мастер-пароль'),
          (_confirmMaster, 'Повтори новый мастер-пароль'),
        ])
          Padding(
            padding: const EdgeInsets.only(top: 12),
            child: TextField(
              controller: controller,
              obscureText: true,
              autocorrect: false,
              autofillHints: const [],
              enableSuggestions: false,
              enabled: !_busy,
              decoration: _field(label),
            ),
          ),
      ],
      const SizedBox(height: 16),
      FilledButton(
        key: const ValueKey('authenticate'),
        onPressed: _busy
            ? null
            : () {
                final input = _pass.text;
                if (_recovering) {
                  final password = _newMaster.text;
                  if (password != _confirmMaster.text) {
                    setState(
                      () => _status = 'Новые мастер-пароли не совпадают.',
                    );
                    return;
                  }
                  _pass.clear();
                  _newMaster.clear();
                  _confirmMaster.clear();
                  _act(() async {
                    await _client.recover(input, password);
                    _recovering = false;
                  }, success: 'Мастер-пароль обновлён.');
                  return;
                }
                _pass.clear();
                _clearBiometricEnrollment();
                _act(
                  () => _client.signedIn
                      ? _client.unlock(input)
                      : _client.login(input),
                );
              },
        child: Text(
          _recovering
              ? 'Восстановить доступ'
              : _client.signedIn
              ? 'Разблокировать'
              : 'Войти',
        ),
      ),
      if (_biometricAvailable && !_recovering) ...[
        if (_biometricReady) ...[
          OutlinedButton(
            onPressed: _busy ? null : () => _act(_unlockWithBiometrics),
            child: const Text('Разблокировать по отпечатку'),
          ),
          TextButton(
            onPressed: _busy ? null : () => _act(_forgetBiometrics),
            child: const Text('Отключить отпечаток на этом телефоне'),
          ),
        ] else if (_biometricEnrollmentPhrase != null)
          OutlinedButton(
            onPressed: _busy
                ? null
                : () {
                    final password = _pass.text;
                    _pass.clear();
                    _act(
                      () => _enableBiometricUnlock(password),
                      success: 'Разблокировка по отпечатку включена.',
                    );
                  },
            child: const Text('Разблокировать и включить отпечаток'),
          )
        else if (!_client.signedIn)
          OutlinedButton(
            onPressed: _busy
                ? null
                : () {
                    final phrase = _pass.text;
                    _pass.clear();
                    _act(
                      () => _startBiometricEnrollment(phrase),
                      success: 'Введи мастер-пароль, чтобы включить отпечаток.',
                    );
                  },
            child: const Text('Войти и настроить отпечаток'),
          ),
      ],
      if (_client.signedIn)
        TextButton(
          onPressed: _busy
              ? null
              : () => setState(() {
                  _recovering = !_recovering;
                  _clearBiometricEnrollment();
                  _pass.clear();
                  _newMaster.clear();
                  _confirmMaster.clear();
                  _status = null;
                }),
          child: Text(
            _recovering
                ? 'Вернуться к мастер-паролю'
                : 'Использовать ключ восстановления',
          ),
        ),
    ],
  );

  Widget _vault(BuildContext context) {
    final visibleRecords = _client.search(_query.text).toList();
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        Row(
          children: [
            Expanded(
              child: Text(
                'Записи',
                style: Theme.of(context).textTheme.headlineSmall,
              ),
            ),
            TextButton(
              onPressed: _busy ? null : () => _act(_client.refresh),
              child: const Text('Обновить'),
            ),
          ],
        ),
        TextButton(
          onPressed: _busy || _editing != null
              ? null
              : () => setState(() {
                  _status = null;
                  _changingMaster = true;
                }),
          child: const Text('Сменить мастер-пароль'),
        ),
        if (_stale)
          const Text(
            'Показана последняя подтверждённая копия. Актуальность не проверена.',
          ),
        TextField(
          key: const ValueKey('record-search'),
          controller: _query,
          decoration: _field('Поиск по записям'),
          autocorrect: false,
          enableSuggestions: false,
          autofillHints: const [],
          onChanged: (_) => setState(() {}),
        ),
        if (_query.text.trim().isNotEmpty && visibleRecords.isEmpty)
          const Padding(
            padding: EdgeInsets.symmetric(vertical: 12),
            child: Text('Записи не найдены.'),
          ),
        for (final record in visibleRecords) ...[
          ListTile(
            title: Text(record.entry.title),
            subtitle: record.entry.project.isEmpty
                ? null
                : Text(record.entry.project),
            trailing: Row(
              mainAxisSize: MainAxisSize.min,
              children: [
                IconButton(
                  tooltip: 'Редактировать',
                  icon: const Icon(Icons.edit_outlined),
                  onPressed: _busy || _editing != null
                      ? null
                      : () => setState(() => _edit(record)),
                ),
                IconButton(
                  tooltip: 'Удалить запись',
                  icon: const Icon(Icons.delete_outline),
                  onPressed: _busy || _editing != null
                      ? null
                      : () => unawaited(_confirmDelete(context, record)),
                ),
              ],
            ),
            onTap: _busy
                ? null
                : () => setState(
                    () => _selected = _selected == record.id ? null : record.id,
                  ),
          ),
          if (_selected == record.id)
            Padding(
              padding: const EdgeInsets.all(12),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text(
                    record.entry.content,
                    key: const ValueKey('opened-record'),
                  ),
                  if (Platform.isWindows || Platform.isAndroid)
                    TextButton(
                      onPressed: _busy || record.entry.content.isEmpty
                          ? null
                          : () => _act(
                              () => _copySecret(record.entry.content),
                              success: 'Секрет скопирован. Буфер очистится автоматически.',
                            ),
                      child: const Text('Скопировать секрет'),
                    ),
                ],
              ),
            ),
        ],
        const Divider(height: 32),
        if (_editing != null)
          TextButton(
            onPressed: _busy
                ? null
                : () => setState(() {
                    _editing = null;
                    _conflict = null;
                    _title.clear();
                    _project.clear();
                    _content.clear();
                    _status = null;
                  }),
            child: const Text('Отменить редактирование'),
          ),
        if (_conflict case final latest?) ...[
          Text('Актуальная версия ${latest.version}'),
          Text(latest.entry.title),
          if (latest.entry.project.isNotEmpty) Text(latest.entry.project),
          SelectableText(latest.entry.content),
          TextButton(
            onPressed: _busy
                ? null
                : () => setState(() {
                    _edit(latest);
                    _status = null;
                  }),
            child: const Text('Заменить черновик актуальной версией'),
          ),
          const Text('Твой черновик'),
        ],
        TextField(
          key: const ValueKey('title'),
          controller: _title,
          decoration: _field('Название'),
          enabled: !_busy,
        ),
        const SizedBox(height: 12),
        TextField(
          controller: _project,
          decoration: _field('Проект или сервис'),
          enabled: !_busy,
        ),
        const SizedBox(height: 12),
        TextField(
          key: const ValueKey('content'),
          controller: _content,
          decoration: _field('Содержимое'),
          minLines: 3,
          maxLines: 6,
          autocorrect: false,
          enableSuggestions: false,
          autofillHints: const [],
          enabled: !_busy,
        ),
        const SizedBox(height: 16),
        FilledButton(
          key: const ValueKey('save'),
          onPressed: _busy
              ? null
              : () {
                  if (_title.text.trim().isEmpty || _content.text.isEmpty) {
                    setState(
                      () => _status = 'Введи название и содержимое записи.',
                    );
                    return;
                  }
                  _act(
                    () async {
                      final base = _conflict ?? _editing;
                      final draft = VaultEntry(
                        title: _title.text,
                        content: _content.text,
                        project: _project.text,
                        tags: base?.entry.tags ?? const [],
                        comment: base?.entry.comment ?? '',
                      );
                      if (base == null) {
                        await _client.create(draft);
                      } else {
                        await _client.edit(base, draft);
                      }
                      if (!mounted) return;
                      _title.clear();
                      _project.clear();
                      _content.clear();
                      _selected = null;
                      _editing = null;
                      _conflict = null;
                    },
                    pending: 'Сохраняется',
                    success: 'Сохранено',
                  );
                },
          child: Text(
            _conflict == null
                ? 'Сохранить запись'
                : 'Сохранить черновик поверх актуальной версии',
          ),
        ),
      ],
    );
  }

  @override
  Widget build(BuildContext context) => MaterialApp(
    title: 'KotoVault',
    theme: ThemeData(
      colorSchemeSeed: const Color(0xff506c61),
      useMaterial3: true,
    ),
    builder: (context, child) => Listener(
      behavior: HitTestBehavior.translucent,
      onPointerDown: (_) => _recordActivity(),
      onPointerMove: (_) => _recordActivity(),
      onPointerHover: (_) => _recordActivity(),
      onPointerSignal: (_) => _recordActivity(),
      child: child,
    ),
    home: Scaffold(
      appBar: AppBar(
        title: const Text('KotoVault'),
        actions: [
          if (_client.signedIn)
            IconButton(
              tooltip: 'Заблокировать',
              onPressed: _busy ? null : _lock,
              icon: const Icon(Icons.lock_outline),
            ),
        ],
      ),
      body: SafeArea(
        child: SingleChildScrollView(
          padding: const EdgeInsets.all(24),
          child: Center(
            child: ConstrainedBox(
              constraints: const BoxConstraints(maxWidth: 620),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [
                  if (_status case final status?)
                    Padding(
                      padding: const EdgeInsets.only(bottom: 12),
                      child: Text(status, key: const ValueKey('status')),
                    ),
                  _changingMaster
                      ? _firstSetup()
                      : _client.unlocked
                      ? Builder(builder: _vault)
                      : _client.needsSetup
                      ? _firstSetup()
                      : _login(),
                ],
              ),
            ),
          ),
        ),
      ),
    ),
  );
}
