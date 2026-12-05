import 'dart:io';

import 'package:kotovault/vault.dart';
import 'package:sodium/sodium_sumo.dart';

Future<void> main(List<String> args) async {
  final [addresses, vaultId, workDir] = args;
  final sodium = await SodiumSumoInit.init();
  final first = VaultClient(sodium, addresses, vaultId);
  final second = VaultClient(sodium, addresses, vaultId);
  const initial = VaultEntry(title: 'Одна запись', content: 'initial');
  const firstEdit = VaultEntry(
    title: 'Одна запись',
    content: 'first\r\n  edit',
  );
  const draft = VaultEntry(title: 'Одна запись', content: 'second\n  draft');
  const restored = VaultEntry(title: 'Одна запись', content: 'after quorum');
  try {
    await first.login('synthetic stand sign-in only');
    await first.unlock('synthetic stand master password only');
    await first.create(initial);
    await second.login('synthetic stand sign-in only');
    await second.unlock('synthetic stand master password only');
    final old = second.records.single;
    await first.edit(first.records.single, firstEdit);
    try {
      await second.edit(old, draft);
      throw StateError('Stale edit was accepted');
    } on VaultEditConflict catch (error) {
      expectRecord(error.latest, firstEdit, 2);
      await second.edit(error.latest, draft);
    }
    await first.refresh();
    expectRecord(first.records.single, draft, 3);
    expectRecord(second.records.single, draft, 3);
    stdout.writeln(
      'PASS: stale edit stopped, both clients read explicit resolution',
    );

    await File('$workDir/ready').create();
    await waitFor(workDir, 'no-quorum');
    await expectUnavailable(first.refresh);
    await expectUnavailable(() => first.edit(first.records.single, restored));
    expectRecord(first.records.single, draft, 3);
    await File('$workDir/checked').create();
    await waitFor(workDir, 'quorum-restored');
    await first.refresh();
    expectRecord(first.records.single, draft, 3);
    await first.edit(first.records.single, restored);
    await second.refresh();
    expectRecord(second.records.single, restored, 4);
    stdout.writeln(
      'PASS: no fresh read or save without quorum; reading and writing resumed',
    );
  } finally {
    first.close();
    second.close();
  }
}

void expectRecord(VaultRecord record, VaultEntry expected, int version) {
  if (record.version != version || record.entry.content != expected.content) {
    throw StateError('Unexpected record version or content');
  }
}

Future<void> waitFor(String directory, String marker) async {
  final elapsed = Stopwatch()..start();
  final file = File('$directory/$marker');
  while (!await file.exists()) {
    if (elapsed.elapsed > const Duration(seconds: 60)) {
      throw StateError('Timed out waiting for $marker');
    }
    await Future<void>.delayed(const Duration(milliseconds: 100));
  }
}

Future<void> expectUnavailable(Future<void> Function() operation) async {
  try {
    await operation();
  } on VaultUnavailable {
    return;
  }
  throw StateError('Operation succeeded without quorum');
}
