import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';
import 'package:sodium/sodium_sumo.dart';

typedef Json = Map<String, dynamic>;

const standUrls = String.fromEnvironment(
  'KOTO_URLS',
  defaultValue: String.fromEnvironment('KOTO_URL'),
);
const standVaultId = String.fromEnvironment('KOTO_VAULT_ID');
const standTrust = String.fromEnvironment('KOTO_TLS_CA_PEM_B64');
const pilotProfile = bool.fromEnvironment('KOTO_PILOT');
const rehearsalProfile = bool.fromEnvironment('KOTO_REHEARSAL');
const _standBuild =
    !bool.fromEnvironment('dart.vm.product') &&
    !bool.fromEnvironment('dart.vm.profile');

class VaultEntry {
  const VaultEntry({
    required this.title,
    required this.content,
    this.project = '',
    this.tags = const [],
    this.comment = '',
  });

  final String title;
  final String content;
  final String project;
  final List<String> tags;
  final String comment;

  Json toJson() => {
    'title': title,
    'content': content,
    'project': project,
    'tags': tags,
    'comment': comment,
  };

  factory VaultEntry.fromJson(Json json) => VaultEntry(
    title: json['title'] as String,
    content: json['content'] as String,
    project: json['project'] as String,
    tags: List<String>.unmodifiable(json['tags'] as List? ?? const []),
    comment: json['comment'] as String? ?? '',
  );
}

class VaultRecord {
  const VaultRecord._(this.id, this.version, this.entry);

  final String id;
  final int version;
  final VaultEntry entry;
}

class VaultException implements Exception {
  const VaultException(this.message);
  final String message;
}

class VaultUnavailable extends VaultException {
  const VaultUnavailable()
    : super('Нет связи со стендом или кворум недоступен.');
}

class VaultTlsException extends VaultException {
  const VaultTlsException()
    : super('Не удалось установить проверенное TLS-соединение с узлами.');
}

class VaultSetup {
  const VaultSetup._(this.recoveryKey, this._requestBody, [this._session]);
  final int? _session;

  final String recoveryKey;
  final Uint8List _requestBody;
}

class VaultEditConflict extends VaultException {
  const VaultEditConflict(this.latest)
    : super(
        'Запись уже изменена. Сравни актуальную версию со своим черновиком.',
      );

  final VaultRecord latest;
}

class _RevisionConflict extends VaultException {
  const _RevisionConflict()
    : super('Хранилище изменилось. Обнови список и повтори сохранение.');
}

Uint8List _bytes(List<int> data) => Uint8List.fromList(data);
Uint8List _jsonBytes(Json json) => _bytes(utf8.encode(jsonEncode(json)));
Json _json(List<int> data) => jsonDecode(utf8.decode(data)) as Json;
String _sha(List<int> data) => sha256.convert(data).toString();
String _hex(List<int> data) =>
    data.map((byte) => byte.toRadixString(16).padLeft(2, '0')).join();

Uint8List _fromHex(String value, {int length = 16}) {
  if (value.length != length * 2 || !RegExp(r'^[a-f0-9]+$').hasMatch(value)) {
    throw const FormatException('Invalid hexadecimal value');
  }
  return _bytes(
    List.generate(
      length,
      (i) => int.parse(value.substring(2 * i, 2 * i + 2), radix: 16),
    ),
  );
}

class _Snapshot {
  const _Snapshot(
    this.revision,
    this.bundleBytes,
    this.bundle,
    this.manifest,
    this.entries,
  );

  final int revision;
  final Uint8List bundleBytes;
  final Json bundle;
  final Json manifest;
  final Map<String, VaultEntry> entries;
}

List<Uri> _standEndpoints(String addresses, bool tls) {
  final endpoints = addresses
      .split(',')
      .map((part) => Uri.parse(part.trim()))
      .toList();
  final namedProfile = pilotProfile || rehearsalProfile;
  if ((pilotProfile && rehearsalProfile) ||
      (namedProfile ? !tls || endpoints.length != 3 : !_standBuild) ||
      endpoints.length > 3 ||
      endpoints.any(
        (endpoint) =>
            endpoint.scheme != (tls ? 'https' : 'http') ||
            (pilotProfile
                ? endpoint.host.isEmpty
                : !const ['127.0.0.1', '10.0.2.2'].contains(endpoint.host) ||
                      !endpoint.hasPort) ||
            endpoint.port == 0 ||
            endpoint.userInfo.isNotEmpty ||
            (endpoint.path.isNotEmpty && endpoint.path != '/') ||
            endpoint.hasQuery ||
            endpoint.hasFragment,
      ) ||
      endpoints.map((endpoint) => endpoint.origin).toSet().length !=
          endpoints.length) {
    throw VaultException(
      pilotProfile
          ? 'Для пилота нужны три разных HTTPS-адреса и доверенный сертификат.'
          : rehearsalProfile
          ? 'Для Rehearsal нужны три разных локальных HTTPS-адреса и доверенный сертификат.'
          : 'Для стенда нужны разные локальные адреса и отладочная сборка.',
    );
  }
  return endpoints;
}

class _RetryableStatus implements Exception {
  const _RetryableStatus();
}

class VaultClient {
  VaultClient(
    this._sodium,
    String endpoints,
    String vaultId, {
    String trust = standTrust,
    this._connectionFactory,
  }) : _endpoints = _standEndpoints(endpoints, trust.isNotEmpty),
       _vaultId = _fromHex(vaultId),
       _trust = trust;

  HttpClient _standHttp(String trust) {
    final context = SecurityContext(withTrustedRoots: false);
    if (trust.isNotEmpty) {
      context.setTrustedCertificatesBytes(base64Decode(trust));
    }
    final client = HttpClient(context: context)
      ..connectionTimeout = const Duration(seconds: 3)
      ..findProxy = ((_) => 'DIRECT');
    final factory = _connectionFactory;
    if (factory != null) client.connectionFactory = factory;
    return client;
  }

  final SodiumSumo _sodium;
  final List<Uri> _endpoints;
  int _preferred = 0;
  final Uint8List _vaultId;
  final String _trust;
  final Future<ConnectionTask<Socket>> Function(Uri, String?, int?)?
  _connectionFactory;
  HttpClient? _http;
  int _sessionEpoch = 0;
  bool _closed = false;
  String? _token;
  bool _needsSetup = false;
  SecureKey? _root;
  _Snapshot? _snapshot;

  bool get signedIn => _token != null;
  bool get needsSetup => _needsSetup;
  bool get unlocked => _root != null;
  Uri get preferredEndpoint => _endpoints[_preferred];
  Iterable<VaultEntry> get entries => _snapshot?.entries.values ?? const [];
  Iterable<VaultRecord> get records {
    final snapshot = _snapshot;
    if (snapshot == null) return const [];
    return snapshot.entries.keys.map((id) => _record(snapshot, id));
  }

  Iterable<VaultRecord> search(String query) {
    final trimmed = query.trim().toLowerCase();
    if (trimmed.isEmpty) return records;
    final words = trimmed.split(RegExp(r'\s+'));
    return records.where((record) {
      final entry = record.entry;
      final fields = [
        entry.title,
        entry.project,
        entry.comment,
        ...entry.tags,
        entry.content,
      ].map((field) => field.toLowerCase()).toList();
      return words.every((word) => fields.any((field) => field.contains(word)));
    });
  }

  VaultRecord _record(_Snapshot snapshot, String id) {
    final descriptor = (snapshot.manifest['records'] as Json)[id] as Json;
    return VaultRecord._(
      id,
      descriptor['version'] as int,
      snapshot.entries[id]!,
    );
  }

  Future<Json> _request(
    String path, {
    String method = 'GET',
    Uint8List? body,
  }) async {
    if (_closed) throw StateError('Client is closed');
    final epoch = _sessionEpoch;
    final http = _http ??= _standHttp(_trust);
    final first = _preferred;
    final token = _token;
    var handshakeFailed = false;
    // Keep the exact request and session when retrying an ambiguous write.
    for (var round = 0; round < 2; round++) {
      if (round > 0) {
        await Future<void>.delayed(const Duration(milliseconds: 250));
      }
      for (var offset = 0; offset < _endpoints.length; offset++) {
        _checkSession(epoch);
        final index = (first + offset) % _endpoints.length;
        try {
          final reply = await _requestTo(
            http,
            _endpoints[index],
            path,
            method,
            body,
            token,
          );
          _checkSession(epoch);
          _preferred = index;
          return reply;
        } on HandshakeException {
          handshakeFailed = true;
          continue;
        } on SocketException {
          continue;
        } on HttpException {
          continue;
        } on TimeoutException {
          continue;
        } on _RetryableStatus {
          continue;
        }
      }
    }
    _checkSession(epoch);
    if (handshakeFailed) {
      throw const VaultTlsException();
    }
    throw const VaultUnavailable();
  }

  Future<Json> _requestTo(
    HttpClient http,
    Uri endpoint,
    String path,
    String method,
    Uint8List? body,
    String? token,
  ) async {
    const timeout = Duration(seconds: 6);
    final request = await http
        .openUrl(method, endpoint.resolve(path))
        .timeout(const Duration(seconds: 3));
    request.followRedirects = false;
    if (token != null) {
      request.headers.set(HttpHeaders.authorizationHeader, 'Bearer $token');
    }
    if (body != null) {
      request.headers.contentType = ContentType.json;
      request.add(body);
    }
    final reply = await request.close().timeout(
      timeout,
      onTimeout: () {
        request.abort();
        throw TimeoutException('No response headers', timeout);
      },
    );
    final data = await reply
        .timeout(timeout)
        .fold<BytesBuilder>(BytesBuilder(), (out, chunk) {
          if (out.length + chunk.length > 32 * 1024 * 1024) {
            throw const FormatException('Snapshot exceeds stand limit');
          }
          return out..add(chunk);
        })
        .timeout(timeout);
    switch (reply.statusCode) {
      case 200:
        return _json(data.takeBytes());
      case 401:
        throw const VaultException('Вход отклонён или сессия истекла.');
      case 409:
        throw const _RevisionConflict();
      case 502:
      case 503:
      case 504:
        throw const _RetryableStatus();
      default:
        throw const VaultException('Стенд не подтвердил операцию.');
    }
  }

  Future<void> login(String phrase) async {
    lock();
    final epoch = _sessionEpoch;
    final reply = await _request(
      '/v1/login',
      method: 'POST',
      body: _jsonBytes({'phrase': phrase}),
    );
    _checkSession(epoch);
    _token = reply['token'] as String;
    try {
      final wire = await _request('/v1/vault');
      _needsSetup =
          wire['revision'] == 0 &&
          wire['manifest'] == null &&
          (wire['records'] as Json).isEmpty;
    } catch (_) {
      if (epoch == _sessionEpoch) lock();
      rethrow;
    }
  }

  void _checkSession(int epoch) {
    if (epoch != _sessionEpoch) {
      throw const VaultException('Хранилище заблокировано.');
    }
  }

  VaultSetup prepareSetup(String masterPassword) {
    if (!signedIn || !needsSetup) throw StateError('Setup is not available');
    _validateNewMaster(masterPassword);
    final root = _sodium.secureRandom(32);
    final recovery = _sodium.secureRandom(32);
    try {
      final salt = _sodium.randombytes.buf(16);
      final master = _passwordKey(masterPassword, salt);
      final manifestKey = _subkey(root, 1);
      try {
        final bundle = _jsonBytes({
          'salt': base64Encode(salt),
          'master': _wrapRoot(root, master, 'master'),
          'recovery': _wrapRoot(root, recovery, 'recovery'),
          'manifest': base64Encode(
            _seal(
              manifestKey,
              ascii.encode('manifest'),
              _jsonBytes({
                'sequence': 0,
                'previous': null,
                'records': <String, dynamic>{},
              }),
            ),
          ),
        });
        return VaultSetup._(
          recovery.runUnlockedSync(_hex),
          _jsonBytes({
            'id': _hex(_sodium.randombytes.buf(16)),
            'base': 0,
            'manifest': base64Encode(bundle),
          }),
        );
      } finally {
        master.dispose();
        manifestKey.dispose();
      }
    } finally {
      root.dispose();
      recovery.dispose();
    }
  }

  Future<void> finishSetup(VaultSetup setup, String copiedKey) async {
    if (!signedIn || !needsSetup) throw StateError('Setup is not available');
    if (copiedKey.trim().toLowerCase() != setup.recoveryKey) {
      throw const VaultException('Ключ не совпадает. Сверь сохранённую копию.');
    }
    try {
      await _request('/v1/vault', method: 'PUT', body: setup._requestBody);
      _needsSetup = false;
    } on _RevisionConflict {
      _needsSetup = false;
      throw const VaultException(
        'Хранилище уже настроено. Войди с действующим мастер-паролем.',
      );
    }
  }

  Future<VaultSetup> prepareMasterChange(
    String currentPassword,
    String newPassword,
  ) async {
    if (!unlocked) throw StateError('Vault is locked');
    _validateNewMaster(newPassword);
    if (newPassword == currentPassword) {
      throw const VaultException('Задай другой мастер-пароль.');
    }
    final epoch = _sessionEpoch;
    final wire = await _request('/v1/vault');
    _checkSession(epoch);
    final envelope = _json(base64Decode(wire['manifest'] as String));
    final currentKey = _passwordKey(
      currentPassword,
      base64Decode(envelope['salt'] as String),
    );
    late final SecureKey root;
    try {
      root = _openRoot(currentKey, 'master', envelope);
    } on SodiumException {
      throw const VaultException('Текущий мастер-пароль не подошёл.');
    } finally {
      currentKey.dispose();
    }
    final recovery = _sodium.secureRandom(32);
    try {
      final current = _decode(wire, root);
      final updated = _rewrap(current, root, newPassword, recovery: recovery);
      return VaultSetup._(
        recovery.runUnlockedSync(_hex),
        _wrapRequest(current.revision, updated.bundleBytes),
        epoch,
      );
    } finally {
      root.dispose();
      recovery.dispose();
    }
  }

  Future<void> finishMasterChange(VaultSetup change, String copiedKey) async {
    if (!unlocked || change._session != _sessionEpoch) {
      throw const VaultException('Начни смену мастер-пароля заново.');
    }
    if (copiedKey.trim().toLowerCase() != change.recoveryKey) {
      throw const VaultException('Ключ не совпадает. Сверь сохранённую копию.');
    }
    try {
      await _request('/v1/vault', method: 'PUT', body: change._requestBody);
    } on _RevisionConflict {
      throw const VaultException(
        'Хранилище изменилось. Отмени и начни смену мастер-пароля заново.',
      );
    }
    lock();
  }

  String _wrapRoot(SecureKey root, SecureKey wrapper, String purpose) =>
      base64Encode(
        root.runUnlockedSync(
          (bytes) => _seal(wrapper, ascii.encode(purpose), _bytes(bytes)),
        ),
      );

  void _validateNewMaster(String password) {
    if (password.length < 16) {
      throw const VaultException(
        'Новый мастер-пароль должен содержать минимум 16 символов.',
      );
    }
  }

  Uint8List _aad(List<int> purpose) =>
      _bytes([...ascii.encode('KotoVault/v1/'), ..._vaultId, ...purpose]);

  SecureKey _subkey(SecureKey root, int index) =>
      _sodium.crypto.kdf.deriveFromKey(
        masterKey: root,
        context: 'KotoVlt1',
        subkeyId: BigInt.from(index),
        subkeyLen: 32,
      );

  Uint8List _open(SecureKey key, List<int> purpose, Uint8List envelope) {
    final aead = _sodium.crypto.aeadXChaCha20Poly1305IETF;
    if (envelope.length < aead.nonceBytes + aead.aBytes) {
      throw const FormatException('Invalid envelope');
    }
    return aead.decrypt(
      cipherText: Uint8List.sublistView(envelope, aead.nonceBytes),
      nonce: Uint8List.sublistView(envelope, 0, aead.nonceBytes),
      key: key,
      additionalData: _aad(purpose),
    );
  }

  Uint8List _seal(SecureKey key, List<int> purpose, Uint8List payload) {
    final aead = _sodium.crypto.aeadXChaCha20Poly1305IETF;
    final nonce = _sodium.randombytes.buf(aead.nonceBytes);
    try {
      return _bytes([
        ...nonce,
        ...aead.encrypt(
          message: payload,
          nonce: nonce,
          key: key,
          additionalData: _aad(purpose),
        ),
      ]);
    } finally {
      payload.fillRange(0, payload.length, 0);
    }
  }

  Future<void> unlock(
    String password, {
    Future<void> Function(Uint8List key)? enrollBiometric,
  }) async {
    final epoch = _sessionEpoch;
    final wire = await _request('/v1/vault');
    _checkSession(epoch);
    final bundle = _json(base64Decode(wire['manifest'] as String));
    final key = _passwordKey(password, base64Decode(bundle['salt'] as String));
    try {
      final root = _openRoot(key, 'master', bundle);
      try {
        _setUnlocked(root, _decode(wire, root));
      } catch (_) {
        root.dispose();
        rethrow;
      }
      if (enrollBiometric != null) {
        final keyBytes = key.runUnlockedSync(Uint8List.fromList);
        try {
          await enrollBiometric(keyBytes);
        } finally {
          keyBytes.fillRange(0, keyBytes.length, 0);
        }
      }
    } finally {
      key.dispose();
    }
  }

  Future<void> unlockWithBiometric(String phrase, Uint8List keyBytes) async {
    await login(phrase);
    final epoch = _sessionEpoch;
    final key = _sodium.secureCopy(keyBytes);
    try {
      final wire = await _request('/v1/vault');
      _checkSession(epoch);
      final bundle = _json(base64Decode(wire['manifest'] as String));
      final root = _openRoot(key, 'master', bundle);
      try {
        _setUnlocked(root, _decode(wire, root));
      } catch (_) {
        root.dispose();
        rethrow;
      }
    } catch (_) {
      if (epoch == _sessionEpoch) lock();
      rethrow;
    } finally {
      key.dispose();
    }
  }

  SecureKey _passwordKey(String password, Uint8List salt) =>
      _sodium.crypto.pwhash.callStr(
        password: password,
        salt: salt,
        outLen: 32,
        opsLimit: 3,
        memLimit: 64 * 1024 * 1024,
        alg: CryptoPwhashAlgorithm.argon2id13,
      );

  SecureKey _openRoot(SecureKey key, String purpose, Json bundle) {
    final clear = _open(
      key,
      ascii.encode(purpose),
      base64Decode(bundle[purpose] as String),
    );
    try {
      if (clear.length != 32) throw const FormatException('Invalid vault key');
      return _sodium.secureCopy(clear);
    } finally {
      clear.fillRange(0, clear.length, 0);
    }
  }

  void _setUnlocked(SecureKey root, _Snapshot snapshot) {
    _root?.dispose();
    _root = root;
    _snapshot = snapshot;
  }

  Uint8List _wrapRequest(int revision, Uint8List data) => _jsonBytes({
    'id': _hex(_sodium.randombytes.buf(16)),
    'base': revision,
    'manifest': base64Encode(data),
  });

  _Snapshot _rewrap(
    _Snapshot current,
    SecureKey root,
    String password, {
    SecureKey? recovery,
  }) {
    final salt = _sodium.randombytes.buf(16);
    final key = _passwordKey(password, salt);
    final manifestKey = _subkey(root, 1);
    try {
      final manifest = {
        ...current.manifest,
        'sequence': (current.manifest['sequence'] as int) + 1,
        'previous': _sha(current.bundleBytes),
      };
      final updated = {
        ...current.bundle,
        'salt': base64Encode(salt),
        'master': _wrapRoot(root, key, 'master'),
        if (recovery != null) 'recovery': _wrapRoot(root, recovery, 'recovery'),
        'manifest': base64Encode(
          _seal(manifestKey, ascii.encode('manifest'), _jsonBytes(manifest)),
        ),
      };
      return _Snapshot(
        current.revision,
        _jsonBytes(updated),
        updated,
        manifest,
        current.entries,
      );
    } finally {
      key.dispose();
      manifestKey.dispose();
    }
  }

  Future<void> recover(String recoveryHex, String newPassword) async {
    _validateNewMaster(newPassword);
    late final Uint8List recoveryBytes;
    try {
      recoveryBytes = _fromHex(recoveryHex.trim().toLowerCase(), length: 32);
    } on FormatException {
      throw const VaultException(
        'Введи 64 шестнадцатеричных символа ключа восстановления.',
      );
    }
    final recovery = _sodium.secureCopy(recoveryBytes);
    recoveryBytes.fillRange(0, recoveryBytes.length, 0);
    SecureKey? pendingRoot;
    try {
      final wire = await _request('/v1/vault');
      final envelope = _json(base64Decode(wire['manifest'] as String));
      final root = _openRoot(recovery, 'recovery', envelope);
      pendingRoot = root;
      final current = _decode(wire, root);
      final updated = _rewrap(current, root, newPassword);
      final receipt = await _request(
        '/v1/vault',
        method: 'PUT',
        body: _wrapRequest(current.revision, updated.bundleBytes),
      );
      _setUnlocked(
        root,
        _Snapshot(
          receipt['revision'] as int,
          updated.bundleBytes,
          updated.bundle,
          updated.manifest,
          updated.entries,
        ),
      );
      pendingRoot = null;
    } finally {
      pendingRoot?.dispose();
      recovery.dispose();
    }
  }

  Uint8List _recordContext(String id, int version) => _bytes([
    ...ascii.encode('record/'),
    ..._fromHex(id),
    ...(ByteData(8)..setUint64(0, version)).buffer.asUint8List(),
  ]);

  Json _openJson(SecureKey key, List<int> purpose, Uint8List cipher) {
    final bytes = _open(key, purpose, cipher);
    try {
      return _json(bytes);
    } finally {
      bytes.fillRange(0, bytes.length, 0);
    }
  }

  _Snapshot _decode(Json wire, SecureKey root) {
    final bundleBytes = base64Decode(wire['manifest'] as String);
    final bundle = _json(bundleBytes);
    final manifestKey = _subkey(root, 1);
    try {
      final manifest = _openJson(
        manifestKey,
        ascii.encode('manifest'),
        base64Decode(bundle['manifest'] as String),
      );
      final expected = manifest['records'] as Json;
      final records = wire['records'] as Json;
      if (expected.length != records.length) {
        throw const FormatException('Incomplete snapshot');
      }
      final recordKey = _subkey(root, 2);
      try {
        final entries = <String, VaultEntry>{};
        for (final item in expected.entries) {
          final descriptor = item.value as Json;
          final cipher = base64Decode(records[item.key] as String);
          if (_sha(cipher) != descriptor['sha256']) {
            throw const FormatException('Record digest mismatch');
          }
          entries[item.key] = VaultEntry.fromJson(
            _openJson(
              recordKey,
              _recordContext(item.key, descriptor['version'] as int),
              cipher,
            ),
          );
        }
        return _Snapshot(
          wire['revision'] as int,
          bundleBytes,
          bundle,
          manifest,
          entries,
        );
      } finally {
        recordKey.dispose();
      }
    } finally {
      manifestKey.dispose();
    }
  }

  Future<bool> refreshIfChanged() async {
    final previous = _snapshot!;
    final reply = await _request('/v1/vault/revision');
    if (!identical(previous, _snapshot) ||
        reply['revision'] == previous.revision) {
      return false;
    }
    await refresh();
    return !identical(previous, _snapshot);
  }

  Future<void> refresh() async {
    if (_root == null) throw StateError('Locked');
    final before = _snapshot;
    final wire = await _request('/v1/vault');
    final root = _root;
    if (root == null) throw StateError('Locked');
    final previous = _snapshot!;
    final revision = wire['revision'] as int;
    if (!identical(before, previous) && revision <= previous.revision) return;
    final snapshot = _decode(wire, root);
    final sequence = snapshot.manifest['sequence'] as int;
    final priorSequence = previous.manifest['sequence'] as int;
    if (sequence < priorSequence ||
        (sequence == priorSequence &&
            _sha(snapshot.bundleBytes) != _sha(previous.bundleBytes))) {
      throw const VaultException('Получена устаревшая или подменённая версия.');
    }
    _snapshot = snapshot;
  }

  Future<void> create(VaultEntry entry) =>
      _save(entry, _hex(_sodium.randombytes.buf(16)), 1);

  Future<void> edit(VaultRecord original, VaultEntry draft) async {
    for (var attempt = 0; attempt < 2; attempt++) {
      final snapshot = _snapshot!;
      if (!snapshot.entries.containsKey(original.id)) {
        throw const VaultException(
          'Запись больше недоступна. Черновик остался в форме.',
        );
      }
      final latest = _record(snapshot, original.id);
      if (latest.version != original.version) throw VaultEditConflict(latest);
      try {
        await _save(draft, latest.id, latest.version + 1);
        return;
      } on _RevisionConflict {
        // A 409 is definitive. Refresh before deciding whether this record changed.
        await refresh();
        final next = _snapshot!;
        if (!next.entries.containsKey(original.id)) {
          throw const VaultException(
            'Запись уже удалена. Черновик остался в форме.',
          );
        }
        final updated = _record(next, original.id);
        if (updated.version != original.version) {
          throw VaultEditConflict(updated);
        }
        if (attempt == 1) rethrow;
      }
    }
  }

  Future<void> delete(VaultRecord original) async {
    final current = _snapshot;
    if (current == null ||
        !current.entries.containsKey(original.id) ||
        _record(current, original.id).version != original.version) {
      throw const VaultException(
        'Запись изменилась или уже удалена. Обнови список.',
      );
    }
    try {
      await _save(null, original.id, original.version);
    } on _RevisionConflict {
      throw const VaultException(
        'Хранилище изменилось. Обнови список и подтверди удаление снова.',
      );
    }
  }

  Future<void> _save(VaultEntry? entry, String id, int version) async {
    final root = _root!;
    final current = _snapshot!;
    final records = {...current.manifest['records'] as Json};
    final entries = {...current.entries};
    Uint8List? record;
    if (entry == null) {
      records.remove(id);
      entries.remove(id);
    } else {
      final payload = _jsonBytes(entry.toJson());
      if (payload.length > 64 * 1024) {
        payload.fillRange(0, payload.length, 0);
        throw const VaultException('Запись превышает лимит стенда в 64 КиБ.');
      }
      final recordKey = _subkey(root, 2);
      try {
        record = _seal(recordKey, _recordContext(id, version), payload);
      } finally {
        recordKey.dispose();
      }
      records[id] = {'version': version, 'sha256': _sha(record)};
      entries[id] = entry;
    }
    final manifestKey = _subkey(root, 1);
    final manifestData = {
      'sequence': (current.manifest['sequence'] as int) + 1,
      'previous': _sha(current.bundleBytes),
      'records': records,
    };
    late final Json bundleData;
    try {
      final manifest = _seal(
        manifestKey,
        ascii.encode('manifest'),
        _jsonBytes(manifestData),
      );
      bundleData = {...current.bundle, 'manifest': base64Encode(manifest)};
    } finally {
      manifestKey.dispose();
    }
    final bundle = _jsonBytes(bundleData);
    if (bundle.length > 512 * 1024) {
      throw const VaultException('Манифест превышает лимит стенда.');
    }
    final receipt = await _request(
      '/v1/vault',
      method: 'PUT',
      body: _jsonBytes({
        'id': _hex(_sodium.randombytes.buf(16)),
        'base': current.revision,
        'manifest': base64Encode(bundle),
        'record_id': id,
        if (record != null) 'record': base64Encode(record) else 'delete': true,
      }),
    );
    final revision = receipt['revision'] as int;
    if (identical(_root, root) && revision >= _snapshot!.revision) {
      _snapshot = _Snapshot(
        revision,
        bundle,
        bundleData,
        manifestData,
        entries,
      );
    }
  }

  void lock() {
    _sessionEpoch++;
    _token = null;
    _needsSetup = false;
    _snapshot = null;
    _root?.dispose();
    _root = null;
    _http?.close(force: true);
    _http = null;
  }

  void close() {
    _closed = true;
    lock();
  }
}
