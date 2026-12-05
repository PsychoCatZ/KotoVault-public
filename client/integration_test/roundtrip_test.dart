import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';
import 'package:kotovault/vault.dart';
import 'package:sodium/sodium_sumo.dart';

const phase = String.fromEnvironment('KOTO_PHASE');
const fromWindows = VaultEntry(
  title: 'Из Windows',
  content: 'windows-test\r\n  строка 2\n',
);
const fromAndroid = VaultEntry(
  title: 'Из Android',
  content: 'android-test\n  строка 2\r\n',
);

void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();
  testWidgets('KotoVault native cross-device round trip / $phase', (
    tester,
  ) async {
    expect(Platform.isWindows || Platform.isAndroid, isTrue);
    await tester.runAsync(() async {
      final sodium = await SodiumSumoInit.init();
      final client = VaultClient(sodium, standUrls, standVaultId);
      try {
        await client.login('synthetic stand sign-in only');
        await client.unlock('synthetic stand master password only');
        switch (phase) {
          case 'windows-write':
            expect(Platform.isWindows, isTrue);
            await client.create(fromWindows);
          case 'android-read-write':
            expect(Platform.isAndroid, isTrue);
            expect(
              client.entries
                  .singleWhere((entry) => entry.title == fromWindows.title)
                  .content,
              fromWindows.content,
            );
            await client.create(fromAndroid);
          case 'windows-read':
            expect(Platform.isWindows, isTrue);
            expect(
              client.entries
                  .singleWhere((entry) => entry.title == fromAndroid.title)
                  .content,
              fromAndroid.content,
            );
          default:
            fail('Use a cross-device stand phase.');
        }
      } finally {
        client.close();
      }
    });
  });
}
