import 'dart:io';

import 'package:kotovault/vault.dart';
import 'package:sodium/sodium_sumo.dart';

Future<void> main(List<String> args) async {
  final [addresses, vaultId, workDir, firstOperation] = args;
  final sodium = await SodiumSumoInit.init();
  final client = VaultClient(sodium, addresses, vaultId);
  const before = VaultEntry(title: 'До отказа', content: 'first\r\n  line\n');
  const after = VaultEntry(
    title: 'После отказа',
    content: 'second\n  line\r\n',
  );
  try {
    await client.login('synthetic stand sign-in only');
    await client.unlock('synthetic stand master password only');
    await client.create(before);
    final initial = Uri.parse(addresses.split(',').first);
    if (client.preferredEndpoint != initial) {
      throw StateError('First write did not use the node scheduled to stop');
    }
    await File('$workDir/ready').create();
    final stopped = File('$workDir/stopped');
    final wait = Stopwatch()..start();
    while (!await stopped.exists()) {
      if (wait.elapsed > const Duration(seconds: 45)) {
        throw StateError('Expected the stand to stop its active node');
      }
      await Future<void>.delayed(const Duration(milliseconds: 100));
    }

    if (firstOperation == 'read') {
      await client.refresh();
      _expectEntry(client, before);
    }
    await client.create(after);
    // Verify persisted state from the server, not the local post-save snapshot.
    await client.refresh();
    if (client.preferredEndpoint == initial) {
      throw StateError('Client did not select a surviving endpoint');
    }
    _expectEntry(client, before);
    _expectEntry(client, after);
    if (client.entries.length != 2) {
      throw StateError('Unexpected extra entries');
    }
  } finally {
    client.close();
  }
}

void _expectEntry(VaultClient client, VaultEntry expected) {
  final saved = client.entries.singleWhere(
    (record) => record.title == expected.title,
  );
  if (saved.content != expected.content) {
    throw StateError('Record content changed');
  }
}
