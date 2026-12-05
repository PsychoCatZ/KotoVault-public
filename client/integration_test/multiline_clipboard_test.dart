import 'dart:io';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';
import 'package:kotovault/main.dart';
import 'package:kotovault/vault.dart';
import 'package:material_ui/material_ui.dart';
import 'package:sodium/sodium_sumo.dart';

import 'clipboard_test.dart' show copy, read;
import 'idle_lock_test.dart' show pause;

const value = 'synthetic α\r\n\r\n  indented  \n\tlast\n';

void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();
  testWidgets('Save across devices and copy the exact multiline value', (
    tester,
  ) async {
    final sodium = await SodiumSumoInit.init();
    final client = VaultClient(sodium, standUrls, standVaultId);
    addTearDown(client.close);
    await tester.runAsync(() async {
      await client.login('synthetic stand sign-in only');
      await client.unlock('synthetic stand master password only');
    });

    MethodCall? copied;
    if (Platform.isWindows) {
      const channel = MethodChannel('kotovault/secret_clipboard');
      final messenger = tester.binding.defaultBinaryMessenger;
      messenger.setMockMethodCallHandler(channel, (call) async {
        if (call.method == 'copy') copied = call;
        return null;
      });
      addTearDown(() => messenger.setMockMethodCallHandler(channel, null));
    }

    await tester.pumpWidget(KotoVaultApp(client: client));
    final source = Platform.isWindows ? 'Windows' : 'Android';
    final peer = Platform.isWindows ? 'Android' : 'Windows';
    await tester.enterText(
      find.byKey(const ValueKey('title')),
      'Multiline $source',
    );
    await tester.enterText(find.byKey(const ValueKey('content')), value);
    await tester.runAsync(() async {
      tester
          .widget<FilledButton>(find.byKey(const ValueKey('save')))
          .onPressed!();
    });

    Future<void> waitFor(Finder finder) async {
      final elapsed = Stopwatch()..start();
      while (finder.evaluate().isEmpty &&
          elapsed.elapsed < const Duration(minutes: 4)) {
        await pause(tester, 200);
      }
      expect(finder, findsOneWidget);
    }

    await waitFor(find.text('Сохранено'));
    final row = find.widgetWithText(ListTile, 'Multiline $peer');
    await waitFor(row);
    await tester.ensureVisible(row);
    await tester.tap(row);
    await tester.pump();
    expect(
      tester.widget<Text>(find.byKey(const ValueKey('opened-record'))).data,
      value,
    );
    await copy(tester);
    if (Platform.isWindows) {
      expect(copied?.arguments, containsPair('text', value));
    } else {
      expect(await read(tester), value);
      await tester.runAsync(
        () =>
            const MethodChannel('kotovault/secret_clipboard')
                .invokeMethod<void>('clear'),
      );
    }
  }, timeout: const Timeout(Duration(minutes: 6)));
}
