import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';
import 'package:kotovault/main.dart';
import 'package:kotovault/vault.dart';
import 'package:material_ui/material_ui.dart';
import 'package:sodium/sodium_sumo.dart';

import 'idle_lock_test.dart' show pause;

void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();

  testWidgets('Automatic refresh keeps the last verified snapshot on failure', (
    tester,
  ) async {
    final sodium = await SodiumSumoInit.init();
    final client = VaultClient(sodium, standUrls, standVaultId);
    addTearDown(client.close);
    await tester.runAsync(() async {
      await client.login('synthetic stand sign-in only');
      await client.unlock('synthetic stand master password only');
    });
    await tester.pumpWidget(KotoVaultApp(client: client));

    final stale = find.text(
      'Показана последняя подтверждённая копия. Актуальность не проверена.',
    );
    final confirmed = find.widgetWithText(ListTile, 'Подтверждённая запись');
    final secret = find.text('synthetic confirmed secret');
    final first = find.widgetWithText(ListTile, 'Запись после повреждения');
    final second = find.widgetWithText(
      ListTile,
      'Запись после неполной выдачи',
    );

    Future<void> waitFor(Finder finder) async {
      final elapsed = Stopwatch()..start();
      while (finder.evaluate().isEmpty &&
          elapsed.elapsed < const Duration(seconds: 20)) {
        await pause(tester, 100);
      }
      expect(finder, findsOneWidget);
    }

    await tester.tap(confirmed);
    await tester.pump();
    expect(secret, findsOneWidget);
    expect(stale, findsNothing);

    await waitFor(stale);
    expect(confirmed, findsOneWidget);
    expect(secret, findsOneWidget);
    expect(first, findsNothing);

    await waitFor(first);
    expect(stale, findsNothing);
    expect(secret, findsOneWidget);

    await waitFor(stale);
    expect(confirmed, findsOneWidget);
    expect(secret, findsOneWidget);
    expect(first, findsOneWidget);
    expect(second, findsNothing);

    await waitFor(second);
    expect(stale, findsNothing);
    expect(confirmed, findsOneWidget);
    expect(secret, findsOneWidget);
    expect(first, findsOneWidget);
  });
}
