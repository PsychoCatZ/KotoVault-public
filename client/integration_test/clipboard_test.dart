import 'dart:io';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';
import 'package:kotovault/main.dart';
import 'package:kotovault/vault.dart';
import 'package:sodium/sodium_sumo.dart';

import 'idle_lock_test.dart' show pause;

const channel = MethodChannel('kotovault/secret_clipboard');
const fixtureTitle = 'Clipboard fixture';
const fixtureText = 'synthetic clipboard\r\n  second line\n';

void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();
  testWidgets('Secret clipboard honors the timer, lock and replacement', (
    tester,
  ) async {
    expect(Platform.isWindows || Platform.isAndroid, isTrue);
    final sodium = await SodiumSumoInit.init();
    final client = VaultClient(sodium, standUrls, standVaultId);
    addTearDown(client.close);
    await tester.runAsync(() async {
      await client.login('synthetic stand sign-in only');
      await client.unlock('synthetic stand master password only');
    });

    // Windows tests its real clipboard separately in an isolated window
    // station. Here verify Flutter dispatch without replacing the user's clip.
    final calls = <MethodCall>[];
    if (Platform.isWindows) {
      tester.binding.defaultBinaryMessenger.setMockMethodCallHandler(channel, (
        call,
      ) async {
        calls.add(call);
        return null;
      });
      addTearDown(
        () => tester.binding.defaultBinaryMessenger.setMockMethodCallHandler(
          channel,
          null,
        ),
      );
    }

    await tester.pumpWidget(
      KotoVaultApp(
        client: client,
        clipboardLifetime: const Duration(seconds: 3),
      ),
    );
    await tester.tap(find.text(fixtureTitle));
    await tester.pump();
    await copy(tester);
    if (Platform.isWindows) {
      final request = calls.single;
      expect(request.method, 'copy');
      expect(request.arguments, {'text': fixtureText, 'timeoutMs': 3000});
      await lock(tester);
      expect(calls.map((call) => call.method), ['copy', 'clear']);
      expect(find.text(fixtureText), findsNothing);
      return;
    }

    expect(await read(tester), fixtureText);
    expect(
      await tester.runAsync(
        () => channel.invokeMethod<bool>('isOwnedSensitive'),
      ),
      isTrue,
    );
    await pause(tester, 3300);
    expect((await read(tester)) ?? '', isEmpty);

    // Replacing a clip with the same text must still change its ownership.
    await copy(tester);
    await tester.runAsync(
      () => Clipboard.setData(const ClipboardData(text: fixtureText)),
    );
    await pause(tester, 3300);
    expect(await read(tester), fixtureText);
    expect(
      await tester.runAsync(
        () => channel.invokeMethod<bool>('isOwnedSensitive'),
      ),
      isFalse,
    );

    await copy(tester);
    expect(await read(tester), fixtureText);
    await lock(tester);
    expect(client.unlocked, isFalse);
    expect(find.text(fixtureText), findsNothing);
    expect((await read(tester)) ?? '', isEmpty);
  });
}

Future<String?> read(WidgetTester tester) => tester.runAsync<String?>(
  () async => (await Clipboard.getData(Clipboard.kTextPlain))?.text,
);

Future<void> copy(WidgetTester tester) async {
  final button = find.text('Скопировать секрет');
  await tester.ensureVisible(button);
  await tester.runAsync(() => tester.tap(button));
  await pause(tester, 200);
  expect(
    find.text('Секрет скопирован. Буфер очистится автоматически.'),
    findsOneWidget,
  );
}

Future<void> lock(WidgetTester tester) async {
  await tester.runAsync(() => tester.tap(find.byTooltip('Заблокировать')));
  await pause(tester, 200);
}
