import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';
import 'package:kotovault/main.dart';
import 'package:kotovault/vault.dart';
import 'package:material_ui/material_ui.dart';
import 'package:sodium/sodium_sumo.dart';

void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();
  testWidgets('Idle lock clears the record and requires a fresh unlock', (
    tester,
  ) async {
    expect(Platform.isWindows || Platform.isAndroid, isTrue);
    const login = 'synthetic stand sign-in only';
    const master = 'synthetic stand master password only';
    const title = 'Idle lock fixture';
    const content = 'synthetic idle lock\r\n  second line\n';
    final sodium = await SodiumSumoInit.init();
    final client = VaultClient(sodium, standUrls, standVaultId);
    addTearDown(client.close);
    await tester.runAsync(() async {
      await client.login(login);
      await client.unlock(master);
    });
    await tester.pumpWidget(
      KotoVaultApp(client: client, idleTimeout: const Duration(seconds: 3)),
    );
    await tester.tap(find.text(title));
    await tester.pump();
    expect(find.text(content), findsOneWidget);

    await pause(tester, 1700);
    await tester.tap(find.text(title));
    await tester.pump();
    await pause(tester, 1700);
    expect(
      client.unlocked,
      isTrue,
      reason: 'Touch/click should restart the idle timer',
    );
    await tester.tap(find.text(title));
    await tester.pump();
    expect(find.text(content), findsOneWidget);
    await waitUntil(tester, () => !client.signedIn);
    expect(client.unlocked, isFalse);
    expect(client.entries, isEmpty);
    expect(find.text(title), findsNothing);
    expect(find.text(content), findsNothing);
    expect(find.text('Заблокировано по бездействию.'), findsOneWidget);

    await enter(tester, login, () => client.signedIn && !client.unlocked);
    expect(find.text('Разблокировать'), findsOneWidget);
    expect(find.text(title), findsNothing);
    await enter(tester, master, () => client.unlocked);
    await tester.tap(find.text(title));
    await tester.pump();
    expect(find.text(content), findsOneWidget);
  });
}

Future<void> enter(
  WidgetTester tester,
  String value,
  bool Function() ready,
) async {
  final field = find.byKey(const ValueKey('password'));
  tester.widget<TextField>(field).controller!.text = value;
  final button = find.byKey(const ValueKey('authenticate'));
  await tester.runAsync(() async {
    tester.widget<FilledButton>(button).onPressed!();
  });
  await waitUntil(tester, ready);
}

Future<void> pause(WidgetTester tester, int milliseconds) async {
  await tester.runAsync(
    () => Future<void>.delayed(Duration(milliseconds: milliseconds)),
  );
  await tester.pump();
}

Future<void> waitUntil(WidgetTester tester, bool Function() ready) async {
  for (var attempt = 0; attempt < 60; attempt++) {
    await pause(tester, 100);
    if (ready()) return;
  }
  fail('Client did not reach the expected lock state');
}
