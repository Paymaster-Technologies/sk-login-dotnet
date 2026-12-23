#!/usr/bin/env bash
# Syncs the test fixtures from the Secret Keeper repo. The library shares no
# code with the app: what keeps the two in step is these files.
#
#   test_vectors.json   written by the JS generator (tools/test_vectors/generate.js):
#                       keys, the address, envelopes byte for byte, and the
#                       section `save` (saving to the vault, protocol § 4.8):
#                       packets the app accepts and refuses and the envelopes
#                       of one exchange. The app runs the same packets through
#                       its own parser, so the two checks cannot drift apart
#                       unnoticed; and the section `request` (a record of
#                       the service's own type comes back, protocol § 4.6):
#                       links, packets the server must accept and refuse;
#   app_fixtures.json   recorded by the app's own code
#                       (tools/test_vectors/generate_app_fixtures.dart): the
#                       "app writes, server reads" direction of a sign-in, of a
#                       save exchange and of a request for the service's own
#                       record;
#   save_edge_packets.json   packets at the edges of the rules of § 4.8, where
#                       one rule reads differently in Dart (the app),
#                       JavaScript (the Node library) and .NET. `error` is the
#                       answer of the app, `net` the refusal of this library
#                       where it is stricter than the app, `node` the same for
#                       the Node library. The app and the Node library run the
#                       same file.
#
# Only the parts this library uses are kept (identity, envelopes, saving):
# the rest of both files is about formats it does not implement. The vectors
# hold sample data in Russian: they are recorded for the app.
#
#   ./scripts/sync_fixtures.sh [path to the secret_keeper repo]
set -euo pipefail
here="$(cd "$(dirname "$0")/.." && pwd)"
sk="${1:-$here/../secret_keeper}"
out="$here/tests/Paymastech.SkLogin.Tests/Fixtures"
vectors="$sk/tools/test_vectors/test_vectors.json"
app="$sk/extension/test/fixtures/app_fixtures.json"
edge="$sk/tools/test_vectors/save_edge_packets.json"
[ -f "$vectors" ] || { echo "no $vectors" >&2; exit 1; }
[ -f "$app" ] || { echo "no $app" >&2; exit 1; }
[ -f "$edge" ] || { echo "no $edge" >&2; exit 1; }
node - "$vectors" "$app" "$out" <<'EOF'
const fs = require('fs');
const [vectorsPath, appPath, out] = process.argv.slice(2);
const keep = {
  'test_vectors.json': [vectorsPath, [
    'mnemonic', 'seed_hex', 'x25519_private_hex', 'x25519_public_hex', 'ed25519_private_hex', 'ed25519_public_hex',
    'sender_address', 'recipient', 'recipient2', 'recipient3',
    'envelope', 'envelope_meta', 'envelope_to', 'envelope_to_meta', 'envelope_future_flags',
    'save', 'request',
  ]],
  'app_fixtures.json': [appPath, ['generatedBy', 'sender', 'reader', 'other', 'sentAtMs', 'envelopes', 'save', 'request']],
};
for (const [name, [path, keys]] of Object.entries(keep)) {
  const data = JSON.parse(fs.readFileSync(path, 'utf8'));
  const missing = keys.filter((key) => !(key in data));
  if (missing.length) throw new Error(`${path}: no ${missing.join(', ')}`);
  const kept = Object.fromEntries(keys.map((key) => [key, data[key]]));
  if (kept.envelopes) {
    // Plain messages only; the records envelope belongs to another format (protocol § 4.7).
    kept.envelopes = Object.fromEntries(['to_reader', 'to_reader_meta', 'to_self'].map((key) => [key, kept.envelopes[key]]));
  }
  fs.writeFileSync(`${out}/${name}`, JSON.stringify(kept, null, 2) + '\n');
}
EOF
cp "$edge" "$out/save_edge_packets.json"
rev="$(git -C "$sk" rev-parse --short HEAD)"
printf 'secret_keeper %s\n' "$rev" > "$out/SYNCED_FROM"
echo "synced from secret_keeper $rev"
