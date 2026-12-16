import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:kotovault/main.dart';
import 'package:kotovault/vault.dart';
import 'package:material_ui/material_ui.dart';
import 'package:sodium/sodium_sumo.dart';

class _NetworkBinding extends AutomatedTestWidgetsFlutterBinding {
  @override
  bool get overrideHttpClient => false;
}

void main() {
  _NetworkBinding();
  testWidgets('Only a confirmed recovery key commits the password change', (
    tester,
  ) async {
    const phrase = 'synthetic stand sign-in only';
    const oldMaster = 'synthetic stand master password only';
    const newMaster = 'synthetic replacement master password';
    final client = VaultClient(
      await SodiumSumoInit.init(),
      standUrls,
      standVaultId,
    );
    addTearDown(client.close);
    final messenger = tester.binding.defaultBinaryMessenger;
    const capture = MethodChannel('kotovault/window_capture');
    final captureStates = <bool>[];
    messenger.setMockMethodCallHandler(capture, (call) async {
      captureStates.add(call.arguments as bool);
      return null;
    });
    addTearDown(() => messenger.setMockMethodCallHandler(capture, null));
    await tester.runAsync(() async {
      await client.login(phrase);
      await client.unlock(oldMaster);
    });
    await tester.pumpWidget(KotoVaultApp(client: client));
    await tester.tap(find.text('Сменить мастер-пароль'));
    await tester.pumpAndSettle();
    for (final (key, value) in [
      ('current-master', oldMaster),
      ('setup-master', newMaster),
      ('setup-master-repeat', newMaster),
    ]) {
      await tester.enterText(find.byKey(ValueKey(key)), value);
    }

    await tester.runAsync(() async {
      await tester.tap(find.text('Выдать ключ восстановления'));
      await waitFor(tester, find.byKey(const ValueKey('issued-recovery-key')));
    });
    final issued = find.byKey(const ValueKey('issued-recovery-key'));
    final key = tester.widget<Text>(issued).data!;
    expect(captureStates, [true]);
    await tester.tap(find.text('Скрыть ключ и подтвердить'));
    await tester.pumpAndSettle();
    expect(issued, findsNothing);
    expect(captureStates, [true, false]);
    await tester.enterText(
      find.byKey(const ValueKey('setup-recovery-confirm')),
      key,
    );
    await tester.runAsync(() async {
      await tester.tap(find.text('Сменить мастер-пароль'));
      await waitFor(tester, find.text('Фраза входа'));
    });
    expect(client.unlocked, isFalse);
    expect(find.text('Фраза входа'), findsOneWidget);
  });
}

Future<void> waitFor(WidgetTester tester, Finder target) async {
  for (var attempt = 0; attempt < 50; attempt++) {
    await tester.pump();
    if (target.evaluate().isNotEmpty) return;
    await Future<void>.delayed(const Duration(milliseconds: 100));
  }
  fail('Expected password-change screen did not appear');
}
