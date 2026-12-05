import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';
import 'package:kotovault/main.dart';
import 'package:kotovault/vault.dart';
import 'package:sodium/sodium_sumo.dart';

const phase = String.fromEnvironment('KOTO_ACCESS_PHASE');
const originalLogin = 'synthetic stand sign-in only';
const newLogin = 'synthetic reset sign-in only';
const originalMaster = 'synthetic stand master password only';
const newMaster = 'synthetic replacement master password';
const title = 'Access recovery fixture';
const content = 'synthetic recovery\r\n  second line\n';

void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();
  testWidgets('KotoVault access recovery / $phase', (tester) async {
    final sodium = await SodiumSumoInit.init();
    final client = VaultClient(sodium, standUrls, standVaultId);
    addTearDown(client.close);
    await tester.runAsync(() async {
      if (phase == 'new-device') {
        expect(Platform.isAndroid, isTrue);
        expect(client.signedIn, isFalse);
        await client.login(originalLogin);
        await client.unlock(originalMaster);
      } else {
        expect(phase, 'recover');
        expect(Platform.isWindows, isTrue);
        await expectLater(
          client.login(originalLogin),
          throwsA(isA<VaultException>()),
        );
        await client.login(newLogin);
        await expectLater(
          client.recover('00' * 32, newMaster),
          throwsA(isA<SodiumException>()),
        );
        expect(client.unlocked, isFalse);
        // The client has not been given the old master password at this point.
        await client.recover('4b' * 32, newMaster);
        expect(client.entries.single.content, content);
        client.lock();
        await client.login(newLogin);
        await expectLater(
          client.unlock(originalMaster),
          throwsA(isA<SodiumException>()),
        );
        expect(client.unlocked, isFalse);
        await client.unlock(newMaster);
      }
      expect(client.entries.single.content, content);
    });
    await tester.pumpWidget(KotoVaultApp(client: client));
    await tester.tap(find.text(title));
    await tester.pump();
    expect(find.text(content), findsOneWidget);
  });
}
