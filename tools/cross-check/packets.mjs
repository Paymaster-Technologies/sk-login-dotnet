// Cross-check of the packet rules (saving to the vault, protocol § 4.8): the
// Node core (@paymastech/sk-login-core, checkSavePacket) runs the packets the
// .NET tests run, and must answer what the fixtures say.
//
//   test_vectors.json        section save: the protocol vectors of the app;
//   save_edge_packets.json   the app's list of places where one rule reads
//                            differently in Dart, JavaScript and .NET. The
//                            expected answer of Node is `node` where it is
//                            set (the Node library is stricter than the
//                            app), otherwise `error`, the answer of the app.
//
//   node tools/cross-check/packets.mjs
//
// SK_LOGIN_CORE: path to the built core (default ../sk_login/packages/core/dist/index.js).

import { readFileSync } from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

const corePath = process.env.SK_LOGIN_CORE ?? path.resolve(import.meta.dirname, '../../../sk_login/packages/core/dist/index.js');
const { checkSavePacket } = await import(pathToFileURL(corePath).href);
const fixtures = path.resolve(import.meta.dirname, '../../tests/Paymastech.SkLogin.Tests/Fixtures');
const load = (name) => JSON.parse(readFileSync(path.join(fixtures, name), 'utf8'));

let failed = 0;
for (const [name, list] of [
  ['test_vectors.json', load('test_vectors.json').save],
  ['save_edge_packets.json', load('save_edge_packets.json')],
]) {
  let differ = 0;
  for (const vector of list.packets) {
    const expected = vector.node ?? vector.error ?? 'accept';
    let answer = 'accept';
    try {
      checkSavePacket(vector.packet, vector.site ?? list.site);
    } catch (e) {
      answer = e.code ?? `throws ${e}`;
    }
    if (answer !== expected) {
      differ += 1;
      console.log(`  DIFFERS  ${name}: ${vector.note}: expected ${expected}, the Node core answers ${answer}`);
    }
  }
  failed += differ;
  console.log(`  ${differ ? 'FAIL' : 'ok'}  ${name}: ${list.packets.length} packets, ${differ} differ`);
}
process.exit(failed ? 1 : 0);
