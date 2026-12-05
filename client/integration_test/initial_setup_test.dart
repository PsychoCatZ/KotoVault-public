import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';
import 'package:kotovault/main.dart';
import 'package:kotovault/vault.dart';
import 'package:material_ui/material_ui.dart';
import 'package:sodium/sodium_sumo.dart';

void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();
  testWidgets(
    'Issue a recovery key, exclude its window from capture, then recover',
    (tester) async {
      const login = 'synthetic stand sign-in only';
      const master = 'synthetic initial setup master';
      const replacement = 'synthetic recovered setup master';
      const entry = VaultEntry(
        title: 'New vault',
        content: 'synthetic\r\n  setup\n',
      );
      final sodium = await SodiumSumoInit.init();
      final client = VaultClient(sodium, standUrls, standVaultId);
      final fresh = VaultClient(sodium, standUrls, standVaultId);
      addTearDown(client.close);
      addTearDown(fresh.close);

      await tester.runAsync(() => client.login(login));
      expect(client.needsSetup, isTrue);
      await tester.pumpWidget(
        Stack(
          textDirection: TextDirection.ltr,
          children: [
            Positioned.fill(child: KotoVaultApp(client: client)),
            const Positioned(
              left: 12,
              top: 65,
              child: IgnorePointer(
                child: ColoredBox(
                  key: ValueKey('capture-marker'),
                  color: Color(0xffed15a9),
                  child: SizedBox(width: 16, height: 16),
                ),
              ),
            ),
          ],
        ),
      );
      await tester.pumpAndSettle();
      await checkCapture(tester, 'visible-first');
      await tester.enterText(
        find.byKey(const ValueKey('setup-master')),
        master,
      );
      await tester.enterText(
        find.byKey(const ValueKey('setup-master-repeat')),
        master,
      );
      final issue = find.text('Выдать ключ восстановления');
      await tester.ensureVisible(issue);
      await tester.tap(issue);
      await tester.pumpAndSettle();
      final keyLabel = find.byKey(const ValueKey('issued-recovery-key'));
      await waitForView(tester, keyLabel);
      await checkCapture(tester, 'excluded');
      final issued = tester.widget<Text>(keyLabel).data!;
      if (!RegExp(r'^[a-f0-9]{64}$').hasMatch(issued)) {
        fail('The issued key has an invalid format');
      }

      await tester.tap(find.text('Скрыть ключ и подтвердить'));
      await tester.pumpAndSettle();
      expect(keyLabel, findsNothing);
      await waitForView(
        tester,
        find.text('Завершить настройку'),
        enabled: true,
      );
      await checkCapture(tester, 'visible');

      await tester.tap(find.text('Показать ключ снова'));
      await waitForView(tester, keyLabel);
      await checkCapture(tester, 'excluded');
      await tester.tap(find.text('Скрыть ключ и подтвердить'));
      await waitForView(
        tester,
        find.text('Завершить настройку'),
        enabled: true,
      );
      await checkCapture(tester, 'visible-last');
      final confirmation = find.byKey(const ValueKey('setup-recovery-confirm'));
      final finish = find.text('Завершить настройку');
      final wrong = (issued.startsWith('0') ? '1' : '0') + issued.substring(1);
      await tester.enterText(confirmation, wrong);
      await tester.tap(finish);
      await tester.pumpAndSettle();
      expect(
        find.text('Ключ не совпадает. Сверь сохранённую копию.'),
        findsOneWidget,
      );
      await tester.runAsync(() => fresh.login(login));
      expect(fresh.needsSetup, isTrue);

      // The Windows integration keyboard does not always reconnect to the
      // still-focused field after the controller clears a rejected attempt.
      tester.widget<TextField>(confirmation).controller!.text = issued;
      await tester.pumpAndSettle();
      final confirmButton = find.widgetWithText(
        FilledButton,
        'Завершить настройку',
      );
      await tester.runAsync(() async {
        tester.widget<FilledButton>(confirmButton).onPressed!();
        for (var attempt = 0; attempt < 100 && client.needsSetup; attempt++) {
          await Future<void>.delayed(const Duration(milliseconds: 100));
        }
      });
      await tester.pumpAndSettle();
      final status = find.byKey(const ValueKey('status'));
      expect(
        client.needsSetup,
        isFalse,
        reason: status.evaluate().isEmpty
            ? null
            : tester.widget<Text>(status).data,
      );
      final unlockedForm = find.text('Разблокировать');
      expect(unlockedForm, findsOneWidget);
      expect(keyLabel, findsNothing);

      await tester.runAsync(() async {
        await client.unlock(master);
        await client.create(entry);
        await fresh.login(login);
        expect(fresh.needsSetup, isFalse);
        await fresh.recover(issued, replacement);
        expect(fresh.entries.single.content, entry.content);
        fresh.lock();
        await fresh.login(login);
        await expectLater(
          fresh.unlock(master),
          throwsA(isA<SodiumException>()),
        );
        await fresh.unlock(replacement);
        expect(fresh.entries.single.content, entry.content);
      });
    },
  );
}

Future<void> waitForView(
  WidgetTester tester,
  Finder finder, {
  bool enabled = false,
}) async {
  for (var attempt = 0; attempt < 50; attempt++) {
    await tester.pump();
    if (finder.evaluate().isNotEmpty &&
        (!enabled ||
            tester
                    .widget<FilledButton>(
                      find.ancestor(
                        of: finder,
                        matching: find.byType(FilledButton),
                      ),
                    )
                    .onPressed !=
                null)) {
      return;
    }
    await tester.runAsync(
      () => Future<void>.delayed(const Duration(milliseconds: 100)),
    );
  }
  fail('Setup did not reach the expected screen');
}

Future<void> checkCapture(WidgetTester tester, String mode) async {
  const python = String.fromEnvironment('KOTO_CAPTURE_PYTHON');
  const probe = String.fromEnvironment('KOTO_CAPTURE_PROBE');
  if (!Platform.isWindows) return;
  if (python.isEmpty || probe.isEmpty) {
    fail('Run this Windows test using stand_smoke.py --initial-setup');
  }
  final point =
      tester.getCenter(find.byKey(const ValueKey('capture-marker'))) *
      tester.view.devicePixelRatio;
  final result = await tester.runAsync(
    () => Process.run(python, [
      probe,
      '$pid',
      mode,
      '${point.dx.round()}',
      '${point.dy.round()}',
    ]),
  );
  if (result == null || result.exitCode != 0) {
    fail('Windows desktop capture check failed: ${result?.stderr}');
  }
  debugPrint((result.stdout as String).trim());
}
