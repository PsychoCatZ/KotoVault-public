import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';
import 'package:kotovault/vault.dart';
import 'package:sodium/sodium_sumo.dart';

void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();
  testWidgets('Verify TLS and continue through a surviving HTTPS node', (
    tester,
  ) async {
    expect(Platform.isWindows || Platform.isAndroid, isTrue);
    await tester.runAsync(() async {
      final sodium = await SodiumSumoInit.init();
      final first = standUrls.split(',').first;
      final preferred = Uri.parse(first);
      final invalid = VaultClient(
        sodium,
        pilotProfile ? standUrls : first,
        standVaultId,
        trust: const String.fromEnvironment('KOTO_WRONG_TLS_CA_PEM_B64'),
      );
      final client = VaultClient(sodium, standUrls, standVaultId);
      final watcher = VaultClient(
        sodium,
        pilotProfile ? standUrls : first,
        standVaultId,
      );
      const login = 'synthetic stand sign-in only';
      const master = 'synthetic stand master password only';
      const before = VaultEntry(
        title: 'HTTPS before',
        content: 'first\r\n  line\n',
      );
      const after = VaultEntry(
        title: 'HTTPS after',
        content: 'second\n  line\r\n',
      );
      try {
        await expectLater(
          invalid.login(login),
          throwsA(isA<VaultTlsException>()),
        );
        expect(invalid.signedIn, isFalse);
        for (final session in [client, watcher]) {
          await session.login(login);
          await session.unlock(master);
        }
        await client.create(before);
        expect(client.preferredEndpoint, preferred);
        final deadline = Stopwatch()..start();
        while (true) {
          try {
            await watcher.refresh();
            if (watcher.preferredEndpoint != preferred) break;
          } on VaultUnavailable {
            break;
          } on VaultTlsException {
            // ADB reverse can accept TCP and close before the TLS handshake
            // when the process behind the forwarded port has stopped.
            break;
          }
          if (deadline.elapsed > const Duration(seconds: 25)) {
            fail('The preferred node did not shut down');
          }
          await Future<void>.delayed(const Duration(milliseconds: 200));
        }
        await client.refresh();
        expect(client.preferredEndpoint, isNot(preferred));
        expect(client.preferredEndpoint.scheme, 'https');
        expect(client.entries.single.content, before.content);
        await client.create(after);
        await client.refresh();
        expect(
          {for (final entry in client.entries) entry.title: entry.content},
          {before.title: before.content, after.title: after.content},
        );
      } finally {
        watcher.close();
        client.close();
        invalid.close();
      }
    });
  });
}
