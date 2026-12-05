import 'dart:io';

import 'package:kotovault/vault.dart';
import 'package:sodium/sodium_sumo.dart';

Future<void> main(List<String> args) async {
  final [addresses, vaultId, ca, recordCount] = args;
  final sodium = await SodiumSumoInit.init();
  final client = VaultClient(sodium, addresses, vaultId, trust: ca);
  try {
    await client.login('synthetic restored reserve sign-in');
    await client.unlock('synthetic stand master password only');
    final count = int.parse(recordCount);
    if (client.entries.length != count ||
        client.entries.any(
          (entry) => entry.content != 'synthetic pilot record',
        )) {
      throw StateError(
        'Restored record contents differ from the pilot fixture',
      );
    }
    const probe = VaultEntry(
      title: 'Local restore rehearsal',
      content: 'synthetic post-restore write',
    );
    await client.create(probe);
    await client.refresh();
    if (client.entries.length != count + 1 ||
        !client.entries.any((entry) => entry.content == probe.content)) {
      throw StateError(
        'The restored cluster did not retain the rehearsal write',
      );
    }
    stdout.writeln('PASS: restored records opened and a new record was saved');
  } finally {
    client.close();
  }
}
