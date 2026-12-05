import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';
import 'package:kotovault/main.dart';
import 'package:kotovault/vault.dart';
import 'package:material_ui/material_ui.dart';
import 'package:sodium/sodium_sumo.dart';

import 'clipboard_test.dart' show lock;
import 'idle_lock_test.dart' show pause;

void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();
  testWidgets('Open and edit the audit fixture, then lock', (tester) async {
    final sodium = await SodiumSumoInit.init();
    final client = VaultClient(sodium, standUrls, standVaultId);
    addTearDown(client.close);
    final fixture = await tester.runAsync(() async {
      await client.login('synthetic stand sign-in only');
      await client.unlock('synthetic stand master password only');
      final record = client.records.single;
      await client.edit(record, record.entry);
      return client.entries.single;
    });
    expect(fixture != null, isTrue);
    await tester.pumpWidget(KotoVaultApp(client: client));
    final search = find.byKey(const ValueKey('record-search'));
    await tester.enterText(search, fixture!.project);
    await tester.pump();
    final row = find.byType(ListTile);
    expect(row, findsOneWidget);
    await tester.tap(row);
    await tester.pump();
    final opened = find.byKey(const ValueKey('opened-record'));
    expect(tester.widget<Text>(opened).data == fixture.content, isTrue);
    await lock(tester);
    expect(client.unlocked, isFalse);
    expect(opened, findsNothing);
    if (Platform.isAndroid) {
      // Flutter uninstalls the test app at teardown. Keep its sandbox readable
      // while the host captures private files and application logs.
      await pause(tester, 20000);
    }
  });
}
