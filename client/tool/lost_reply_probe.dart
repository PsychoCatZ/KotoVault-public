import 'dart:io';

import 'package:kotovault/vault.dart';
import 'package:sodium/sodium_sumo.dart';

Future<void> main(List<String> args) async {
  final addresses = args[0];
  final vaultId = args[1];
  final sodium = await SodiumSumoInit.init();
  final client = VaultClient(
    sodium,
    addresses,
    vaultId,
    trust: args.length > 2 ? args[2] : standTrust,
  );
  const entry = VaultEntry(
    title: 'Потерянный ответ',
    content: 'synthetic lost reply\r\n  second line\n',
  );
  try {
    await client.login('synthetic stand sign-in only');
    await client.unlock('synthetic stand master password only');
    await client.create(entry);
    if (client.preferredEndpoint != Uri.parse(addresses.split(',')[1])) {
      throw StateError('Save did not complete through the second endpoint');
    }
    await client.refresh();
    final saved = client.entries.single;
    if (saved.title != entry.title || saved.content != entry.content) {
      throw StateError('The persisted entry does not match the saved entry');
    }
    stdout.writeln('PASS: Dart save completed and refreshed exactly one entry');
  } finally {
    client.close();
  }
}
