import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';
import 'package:kotovault/main.dart';
import 'package:kotovault/vault.dart';
import 'package:material_ui/material_ui.dart';
import 'package:sodium/sodium_sumo.dart';

import 'idle_lock_test.dart' show pause;

const target = 'Архив Атлас';
const keep = 'Рабочая запись';
const androidSaved = 'Новая запись Android';
const windowsSaved = 'Новая запись Windows';

void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();
  testWidgets('Search and automatically observe remote saves and deletion', (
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
    final field = find.byKey(const ValueKey('record-search'));
    Future<void> search(String query) async {
      final input = tester.widget<TextField>(field);
      input.controller!.text = query;
      input.onChanged!(query);
      await tester.pump();
    }

    Future<void> observe(String title, {bool present = true}) async {
      await search(title);
      final elapsed = Stopwatch()..start();
      final result = find.widgetWithText(ListTile, title);
      while (result.evaluate().isNotEmpty != present) {
        if (elapsed.elapsed > const Duration(minutes: 4)) {
          fail('Automatic refresh did not show the expected state for $title');
        }
        await pause(tester, 250);
      }
      expect(result, present ? findsOneWidget : findsNothing);
    }

    Future<void> save(String title) async {
      await tester.enterText(find.byKey(const ValueKey('title')), title);
      await tester.enterText(
        find.byKey(const ValueKey('content')),
        'synthetic sync',
      );
      final button = find.byKey(const ValueKey('save'));
      await tester.runAsync(() async {
        tester.widget<FilledButton>(button).onPressed!();
      });
      for (var attempt = 0; attempt < 60; attempt++) {
        await pause(tester, 100);
        if (find.text('Сохранено').evaluate().isNotEmpty) return;
      }
      fail('The originating client did not confirm the save');
    }

    Future<void> removeRecord({bool cancel = false}) async {
      await tester.tap(find.byTooltip('Удалить запись'));
      await tester.pumpAndSettle();
      if (cancel) {
        await tester.tap(find.text('Отмена'));
        await tester.pumpAndSettle();
        return;
      }
      final confirm = find.widgetWithText(FilledButton, 'Удалить');
      await tester.runAsync(() => tester.tap(confirm));
      for (var attempt = 0; attempt < 60; attempt++) {
        await pause(tester, 100);
        if (find.text('Запись удалена.').evaluate().isNotEmpty) return;
      }
      fail('The originating client did not confirm deletion');
    }

    expect(find.text(target), findsOneWidget);
    expect(find.text(keep), findsOneWidget);
    await tester.enterText(
      field,
      '  АТЛАС   BACKUP SYNTHETIC FIXTURE VIOLET  ',
    );
    await tester.pump();
    expect(find.text(target), findsOneWidget);
    expect(find.text(keep), findsNothing);

    if (Platform.isWindows) {
      await tester.runAsync(
        () => client.create(
          const VaultEntry(
            title: 'Search observer ready',
            content: 'synthetic ready',
          ),
        ),
      );
      await observe(androidSaved);
      await save(windowsSaved);
      await observe(target, present: false);
      await observe(androidSaved);
      await removeRecord();
    } else {
      expect(Platform.isAndroid, isTrue);
      await save(androidSaved);
      await observe(windowsSaved);
      await search(target);
      await removeRecord(cancel: true);
      expect(client.entries.any((entry) => entry.title == target), isTrue);
      expect(find.widgetWithText(ListTile, target), findsOneWidget);
      await removeRecord();
      await observe(androidSaved, present: false);
    }
    await tester.pumpAndSettle();
    expect(find.widgetWithText(ListTile, target), findsNothing);
    expect(find.text('Записи не найдены.'), findsOneWidget);
    await search('РАБОЧАЯ');
    expect(find.text(keep), findsOneWidget);
    expect(find.text(target), findsNothing);
  }, timeout: const Timeout(Duration(minutes: 6)));
}
