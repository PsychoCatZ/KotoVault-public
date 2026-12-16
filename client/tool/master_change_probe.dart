import 'dart:io';

import 'package:kotovault/vault.dart';
import 'package:sodium/sodium_sumo.dart';

Future<void> main(List<String> args) async {
  final [addresses, vaultId, trust] = args;
  final sodium = await SodiumSumoInit.init();
  final client = VaultClient(sodium, addresses, vaultId, trust: trust);
  final fresh = VaultClient(sodium, addresses, vaultId, trust: trust);
  const phrase = 'synthetic stand sign-in only';
  const oldMaster = 'synthetic stand master password only';
  const newMaster = 'synthetic replacement master password';
  const recoveredMaster = 'synthetic master after recovery';
  final oldRecovery = List.filled(32, '4b').join();

  try {
    await client.login(phrase);
    await client.unlock(oldMaster);
    final before = client.records.single;
    await expectRejected<VaultException>(
      () => client.prepareMasterChange('wrong current master', newMaster),
    );
    final change = await client.prepareMasterChange(oldMaster, newMaster);
    await expectRejected<VaultException>(
      () => client.finishMasterChange(change, oldRecovery),
    );
    await fresh.login(phrase);
    await fresh.unlock(oldMaster);
    verifyRecord(fresh, before);
    await client.finishMasterChange(change, change.recoveryKey);
    if (client.unlocked || client.signedIn) {
      throw StateError('Master change left the changing client unlocked');
    }

    await fresh.login(phrase);
    await expectRejected<SodiumException>(() => fresh.unlock(oldMaster));
    await expectRejected<SodiumException>(
      () => fresh.recover(oldRecovery, recoveredMaster),
    );
    await fresh.unlock(newMaster);
    verifyRecord(fresh, before);
    fresh.lock();
    await fresh.login(phrase);
    await fresh.recover(change.recoveryKey, recoveredMaster);
    verifyRecord(fresh, before);
    fresh.lock();
    await fresh.login(phrase);
    await fresh.unlock(recoveredMaster);
    verifyRecord(fresh, before);
    stdout.writeln(
      'PASS: master change and recovery both preserved the existing record',
    );
  } finally {
    client.close();
    fresh.close();
  }
}

void verifyRecord(VaultClient client, VaultRecord before) {
  final record = client.records.single;
  if (record.id != before.id ||
      record.version != before.version ||
      record.entry.title != before.entry.title ||
      record.entry.content != before.entry.content) {
    throw StateError('The existing record changed');
  }
}

Future<void> expectRejected<T extends Object>(
  Future<void> Function() run,
) async {
  try {
    await run();
  } catch (error) {
    if (error is T) return;
    rethrow;
  }
  throw StateError('Expected rejection of type $T');
}
