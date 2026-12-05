import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';
import 'package:kotovault/main.dart';
import 'package:kotovault/vault.dart';
import 'package:material_ui/material_ui.dart';
import 'package:sodium/sodium_sumo.dart';

const source = String.fromEnvironment('KOTO_RESTORE_SOURCE');
const phase = String.fromEnvironment(
  'KOTO_RESTORE_PHASE',
  defaultValue: 'open',
);
const restoredLogin = 'fresh restored stand sign-in only';
const resetLogin = 'synthetic reset restored sign-in';
const oldMaster = 'synthetic stand master password only';
const newMaster = 'synthetic replacement master password';
const probeTitle = 'Restored cross-device write';
const probeContent = 'synthetic post-restore\r\n  probe\n';

void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();
  testWidgets('Open restored backup $source in KotoVault', (tester) async {
    expect(Platform.isWindows || Platform.isAndroid, isTrue);
    final sodium = await SodiumSumoInit.init();
    final client = VaultClient(sodium, standUrls, standVaultId);
    addTearDown(client.close);
    await tester.runAsync(() async {
      expect(client.signedIn, isFalse);
      if (phase == 'open') {
        await client.login(restoredLogin);
        await client.unlock(oldMaster);
      } else {
        await expectLater(
          client.login(restoredLogin),
          throwsA(isA<VaultException>()),
        );
        await client.login(resetLogin);
        if (phase == 'recover') {
          expect(Platform.isWindows, isTrue);
          await expectLater(
            client.recover('00' * 32, newMaster),
            throwsA(isA<SodiumException>()),
          );
          await client.recover('4b' * 32, newMaster);
          expect(client.entries.length, 2);
          client.lock();
          await client.login(resetLogin);
        } else {
          expect(phase, 'verify');
          expect(Platform.isAndroid, isTrue);
        }
        await expectLater(
          client.unlock(oldMaster),
          throwsA(isA<SodiumException>()),
        );
        await client.unlock(newMaster);
      }
    });
    expect(client.entries.length, phase == 'verify' ? 3 : 2);
    await tester.pumpWidget(KotoVaultApp(client: client));
    for (final (title, text) in [
      ('Backup one', 'first\r\n  line\n'),
      ('Backup two', 'second\n  line\r\n'),
      if (phase == 'verify') (probeTitle, probeContent),
    ]) {
      final tile = find.text(title);
      await tester.ensureVisible(tile);
      await tester.tap(tile);
      await tester.pump();
      expect(find.text(text), findsOneWidget);
    }
    if (phase == 'recover') {
      await tester.enterText(find.byKey(const ValueKey('title')), probeTitle);
      await tester.enterText(
        find.byKey(const ValueKey('content')),
        probeContent,
      );
      await tester.runAsync(() async {
        tester
            .widget<FilledButton>(find.byKey(const ValueKey('save')))
            .onPressed!();
      });
      for (var attempt = 0; attempt < 60; attempt++) {
        await tester.runAsync(
          () => Future<void>.delayed(const Duration(milliseconds: 100)),
        );
        await tester.pump();
        if (find.text('Сохранено').evaluate().isNotEmpty) break;
      }
      expect(find.text('Сохранено'), findsOneWidget);
    }
  });
}
