import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';
import 'package:kotovault/vault.dart';
import 'package:sodium/sodium_sumo.dart';

const original = VaultEntry(title: 'Правка с двух устройств', content: 'base');
const windowsEdit = VaultEntry(
  title: 'Правка с двух устройств',
  content: 'Windows\r\n  edit',
);
const androidDraft = VaultEntry(
  title: 'Правка с двух устройств',
  content: 'Android\n  draft',
);
const marker = VaultEntry(
  title: 'Android открыл исходную версию',
  content: 'ready',
);

void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();
  testWidgets('Concurrent Windows and Android edits', (tester) async {
    await tester.runAsync(() async {
      final sodium = await SodiumSumoInit.init();
      final client = VaultClient(sodium, standUrls, standVaultId);
      final observer = VaultClient(sodium, standUrls, standVaultId);
      try {
        await open(client);
        if (Platform.isWindows) {
          await client.create(original);
          await waitFor(
            client,
            () => client.entries.any((e) => e.title == marker.title),
          );
          await client.edit(shared(client), windowsEdit);
          await waitFor(client, () => shared(client).version == 3);
          expect(shared(client).entry.content, androidDraft.content);
        } else {
          expect(Platform.isAndroid, isTrue);
          await waitFor(
            client,
            () => client.entries.any((e) => e.title == original.title),
          );
          final stale = shared(client);
          expect(stale.version, 1);
          await client.create(marker);
          await open(observer);
          await waitFor(observer, () => shared(observer).version == 2);
          try {
            await client.edit(stale, androidDraft);
            fail('The stale Android write was accepted');
          } on VaultEditConflict catch (error) {
            expect(error.latest.version, 2);
            expect(error.latest.entry.content, windowsEdit.content);
            await client.edit(error.latest, androidDraft);
          }
          await client.refresh();
          expect(shared(client).version, 3);
          expect(shared(client).entry.content, androidDraft.content);
        }
      } finally {
        observer.close();
        client.close();
      }
    });
  }, timeout: const Timeout(Duration(minutes: 8)));
}

VaultRecord shared(VaultClient client) => client.records.singleWhere(
  (record) => record.entry.title == original.title,
);

Future<void> open(VaultClient client) async {
  await client.login('synthetic stand sign-in only');
  await client.unlock('synthetic stand master password only');
}

Future<void> waitFor(VaultClient client, bool Function() condition) async {
  final elapsed = Stopwatch()..start();
  while (!condition()) {
    if (elapsed.elapsed > const Duration(minutes: 5)) {
      throw StateError(
        'The other platform did not reach the expected revision',
      );
    }
    await Future<void>.delayed(const Duration(milliseconds: 350));
    await client.refresh();
  }
}
