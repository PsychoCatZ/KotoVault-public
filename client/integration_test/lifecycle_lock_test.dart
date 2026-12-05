import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';
import 'package:kotovault/main.dart';
import 'package:kotovault/vault.dart';
import 'package:material_ui/material_ui.dart';
import 'package:sodium/sodium_sumo.dart';

import 'idle_lock_test.dart' show enter, pause;

const login = 'synthetic stand sign-in only';
const master = 'synthetic stand master password only';
const title = 'Lifecycle lock fixture';
const content = 'synthetic lifecycle lock\r\n  second line\n';

void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();
  testWidgets('System or background event locks the vault until fresh unlock', (
    tester,
  ) async {
    expect(Platform.isWindows || Platform.isAndroid, isTrue);
    final sodium = await SodiumSumoInit.init();
    final client = VaultClient(sodium, standUrls, standVaultId);
    addTearDown(client.close);
    await tester.runAsync(() async {
      await client.login(login);
      await client.unlock(master);
    });
    await tester.pumpWidget(KotoVaultApp(client: client));
    await openRecord(tester);

    if (Platform.isAndroid) {
      await tester.runAsync(
        () => client.create(
          const VaultEntry(
            title: 'Ready to background',
            content: 'synthetic lifecycle marker',
          ),
        ),
      );
      for (var attempt = 0; attempt < 160; attempt++) {
        await pause(tester, 100);
        if (!client.signedIn &&
            WidgetsBinding.instance.lifecycleState ==
                AppLifecycleState.resumed) {
          break;
        }
      }
      await verifyLocked(
        tester,
        client,
        'Заблокировано при уходе приложения в фон.',
      );
      return;
    }

    const python = String.fromEnvironment('KOTO_LIFECYCLE_PYTHON');
    const probe = String.fromEnvironment('KOTO_LIFECYCLE_PROBE');
    if (python.isEmpty || probe.isEmpty) {
      fail('Run via stand_smoke.py --lifecycle-lock');
    }
    for (final (event, status) in [
      ('lock', 'Заблокировано при блокировке сеанса Windows.'),
      ('suspend', 'Заблокировано при переходе Windows в режим сна.'),
      ('resume', 'Заблокировано при переходе Windows в режим сна.'),
    ]) {
      final result = await tester.runAsync(
        () => Process.run(python, [probe, '$pid', event]),
      );
      expect(result?.exitCode, 0, reason: result?.stderr.toString());
      await pause(tester, 250);
      await verifyLocked(tester, client, status);
    }
  });
}

Future<void> openRecord(WidgetTester tester) async {
  await tester.tap(find.text(title));
  await tester.pump();
  expect(find.text(content), findsOneWidget);
}

Future<void> verifyLocked(
  WidgetTester tester,
  VaultClient client,
  String status,
) async {
  expect(client.signedIn, isFalse);
  expect(client.unlocked, isFalse);
  expect(client.entries, isEmpty);
  expect(find.text(content), findsNothing);
  expect(find.text(status), findsOneWidget);
  await enter(tester, login, () => client.signedIn && !client.unlocked);
  expect(find.text('Разблокировать'), findsOneWidget);
  expect(find.text(title), findsNothing);
  await enter(tester, master, () => client.unlocked);
  await openRecord(tester);
}
