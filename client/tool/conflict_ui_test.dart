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
  testWidgets(
    'Conflict panel keeps the typed draft and shows the latest text',
    (tester) async {
      final sodium = await SodiumSumoInit.init();
      final client = VaultClient(sodium, standUrls, standVaultId);
      final writer = VaultClient(sodium, standUrls, standVaultId);
      addTearDown(writer.close);

      await tester.runAsync(() async {
        await writer.login('synthetic stand sign-in only');
        await writer.unlock('synthetic stand master password only');
        await writer.create(
          const VaultEntry(title: 'UI conflict', content: 'base'),
        );
        await client.login('synthetic stand sign-in only');
        await client.unlock('synthetic stand master password only');
      });
      await tester.pumpWidget(KotoVaultApp(client: client));
      final edit = find.widgetWithText(ListTile, 'UI conflict');
      await tester.tap(
        find.descendant(of: edit, matching: find.byTooltip('Редактировать')),
      );
      await tester.pump();
      const draft = 'synthetic local draft';
      const remote = 'synthetic confirmed content';
      final content = find.byKey(const ValueKey('content'));
      await tester.enterText(content, draft);
      await tester.runAsync(
        () => writer.edit(
          writer.records.singleWhere(
            (record) => record.entry.title == 'UI conflict',
          ),
          const VaultEntry(title: 'UI conflict', content: remote),
        ),
      );
      final save = find.byKey(const ValueKey('save'));
      await tester.ensureVisible(save);
      await tester.runAsync(() => tester.tap(save));
      final panel = find.text('Твой черновик');
      for (
        var attempt = 0;
        attempt < 50 && panel.evaluate().isEmpty;
        attempt++
      ) {
        await tester.runAsync(
          () => Future<void>.delayed(const Duration(milliseconds: 100)),
        );
        await tester.pump();
      }
      expect(panel, findsOneWidget);
      expect(find.text(remote), findsOneWidget);
      expect(tester.widget<TextField>(content).controller!.text, draft);
      expect(
        find.text('Сохранить черновик поверх актуальной версии'),
        findsOneWidget,
      );
    },
  );
}
