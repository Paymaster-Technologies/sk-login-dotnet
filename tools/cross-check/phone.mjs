// Cross-check of the two server implementations: the Node core
// (@paymastech/sk-login-core) plays the Secret Keeper app against a running
// .NET demo. It reads the links the .NET server issues the way the app does
// (site, address, sid, kind, fields from the query), derives the endpoints
// from the site (https://<site>/sk/login, https://<site>/sk/request,
// https://<site>/sk/save), encrypts and decrypts with the Node cryptography,
// and completes a sign-in, a card request and saving to the vault: both
// branches (records bound to the address of the session; a confirmation on
// the page without a session), with the packet checked by the Node core's
// own checkSavePacket.
//
//   dotnet run --project examples/AspNetCoreDemo            (SK_SITE, SK_PATH_BASE as needed)
//   node tools/cross-check/phone.mjs http://127.0.0.1:5000 [/my_application] [http://127.0.0.1:5001]
//
// The first argument is where the demo listens, the second the path the
// application is mounted under (empty for the root of the host). The script
// posts to that local origin instead of https://<host>: everything after
// the host comes from the site in the link.
//
// The third argument is another replica of the same demo (the same
// SK_SERVER_MNEMONIC and REDIS_URL): the page then talks to the first
// replica and the app posts its envelopes to the second, as behind a
// balancer without stickiness. Either way the script listens to the page's
// event stream and checks that every change of a request is signalled.
// SK_LOGIN_CORE: path to the built core (default ../sk_login/packages/core/dist/index.js).

import assert from 'node:assert/strict';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

const [origin, base = '', replica] = process.argv.slice(2);
if (!origin) {
  console.error('usage: node tools/cross-check/phone.mjs <origin> [<path of the application>] [<origin of another replica>]');
  process.exit(2);
}
/** Where the app's envelopes go: the other replica when there is one. */
const appOrigin = replica ?? origin;
const corePath = process.env.SK_LOGIN_CORE ?? path.resolve(import.meta.dirname, '../../../sk_login/packages/core/dist/index.js');
const core = await import(pathToFileURL(corePath).href);
const {
  CHALLENGE_V2,
  checkSavePacket,
  decryptEnvelope,
  deriveIdentityKeys,
  encryptEnvelope,
  extractArmor,
  generateMnemonic,
  loginMeta,
  normalizeSite,
  requestMeta,
  saveMeta,
  senderAddressFromArmor,
} = core;

const phone = deriveIdentityKeys(generateMnemonic());
const page = `${origin}${base}`;
let cookies = '';
const step = (text) => console.log(`  ok  ${text}`);

/** The page's browser: keeps the cookies the demo sets. */
async function browser(method, url, json) {
  const res = await fetch(url, {
    method,
    redirect: 'manual',
    headers: { ...(cookies ? { cookie: cookies } : {}), ...(json ? { 'content-type': 'application/json' } : {}) },
    body: json ? JSON.stringify(json) : undefined,
  });
  const jar = new Map(cookies ? cookies.split('; ').map((c) => c.split(/=(.*)/s).slice(0, 2)) : []);
  for (const line of res.headers.getSetCookie()) {
    const [pair] = line.split(';');
    const [name, value] = pair.split(/=(.*)/s);
    jar.set(name, value);
  }
  cookies = [...jar].map(([name, value]) => `${name}=${value}`).join('; ');
  return res;
}

/** What the app reads from a link, and the endpoint it derives from the site. */
function readLink(payloadUrl, expectedPath, endpoint) {
  const url = new URL(payloadUrl);
  assert.equal(url.origin + url.pathname, `https://secretkeeper.net${expectedPath}`);
  const q = url.searchParams;
  assert.equal(q.get('v'), '1');
  const site = q.get('site');
  // The Node validator accepts what the .NET server issued, unchanged.
  assert.equal(normalizeSite(site), site, `site "${site}" is not in the form the app accepts`);
  const slash = site.indexOf('/');
  const sitePath = slash < 0 ? '' : site.slice(slash);
  assert.equal(sitePath, base, 'the path in the site is the path the application is mounted under');
  // https://<site>/sk/... with the host replaced by the local origin.
  return {
    site,
    address: q.get('address'),
    sid: q.get('sid'),
    kind: q.get('kind'),
    fields: q.get('fields')?.split(','),
    // mode=test (the server's TestMode): the app masks the values and marks its envelopes.
    masked: q.get('mode') === 'test',
    endpoint: `${appOrigin}${sitePath}${endpoint}`,
  };
}

/** The page's event stream for a request: counts the signals. */
function listen(sid) {
  const abort = new AbortController();
  let signals = 0;
  const opened = (async () => {
    const res = await fetch(`${page}/api/sk-events?sid=${encodeURIComponent(sid)}`, { signal: abort.signal });
    assert.equal(res.status, 200);
    assert.match(res.headers.get('content-type'), /^text\/event-stream/);
    const reader = res.body.pipeThrough(new TextDecoderStream()).getReader();
    void (async () => {
      try {
        for (;;) {
          const { done, value } = await reader.read();
          if (done) return;
          signals += value.split('\n').filter((line) => line === 'data: changed').length;
        }
      } catch {
        // Closed by `close`.
      }
    })();
  })();
  return {
    opened,
    /** Wait until `count` signals have come (a signal may cross Redis and a second replica). */
    async expect(count) {
      for (let i = 0; i < 40 && signals < count; i++) await new Promise((resolve) => setTimeout(resolve, 50));
      assert.equal(signals, count, 'signals on the event stream of the page');
    },
    close: () => abort.abort(),
  };
}

const post = (endpoint, armored) => fetch(endpoint, { method: 'POST', headers: { 'content-type': 'text/plain; charset=utf-8' }, body: armored });
const seal = (link, meta, plaintext = '', sender = phone) => encryptEnvelope({ sender, recipientAddress: link.address, plaintext, meta });

/** The challenge envelope: from the address in the link, for this request. */
function openChallenge(link, body, type) {
  const armored = extractArmor(body);
  assert.equal(senderAddressFromArmor(armored), link.address, 'the challenge comes from the address in the link');
  const content = decryptEnvelope({ recipient: phone, armored });
  const meta = JSON.parse(content.meta);
  assert.equal(meta.type, type);
  assert.equal(meta.data.target, link.site);
  assert.equal(meta.data.sid, link.sid);
  assert.equal(meta.data.challenge, CHALLENGE_V2);
  const { code, items } = JSON.parse(content.text);
  assert.match(code, /^\d{6}$/);
  assert.ok(Array.isArray(items) && items.length > 0, 'challenge v2 carries the browser context');
  // A data request of the demo says what the card is for; the lines go before the browser context.
  if (type === 'sk-data-challenge') {
    assert.deepEqual(items.slice(0, 2), [
      { name: 'Order', value: 'Demo order No. 1024' },
      { name: 'Amount', value: '100.00 USD' },
    ]);
    assert.ok(items.length > 2, 'the browser context follows the lines of the request');
  }
  return code;
}

console.log(`cross-check against ${page}/ (Node core as the app, ${phone.address.slice(0, 12)}…)${replica ? `, the app posts to the replica ${replica}` : ''}`);

// The page: its session cookie and the public description.
assert.equal((await browser('GET', `${page}/`)).status, 200);
const target = await (await browser('GET', `${page}/api/sk/target`)).json();
assert.equal(target.url, `https://${target.site}/sk/login`);
assert.equal(target.requestUrl, `https://${target.site}/sk/request`);
step(`target: site ${target.site}, ${target.url}`);

// Sign-in (protocol § 4.5).
{
  const init = await (await browser('POST', `${page}/api/sk/init`)).json();
  const link = readLink(init.payloadUrl, '/auth', '/sk/login');
  assert.equal(link.site, target.site);
  assert.equal(link.address, target.serverAddress);
  assert.equal(init.schemeUrl, `sk://auth?${init.payloadUrl.split('?')[1]}`);
  const events = listen(link.sid);
  await events.opened;

  const first = await post(link.endpoint, seal(link, loginMeta(link.site, 'sk-login', link.sid, CHALLENGE_V2)));
  assert.equal(first.status, 200, await first.clone().text());
  const code = openChallenge(link, await first.text(), 'sk-login-challenge');
  await events.expect(1);
  step(`sign-in: challenge from ${link.endpoint}, the page is signalled`);

  const second = await post(link.endpoint, seal(link, loginMeta(link.site, 'sk-login-code', link.sid), code));
  assert.equal(second.status, 200, await second.clone().text());
  assert.deepEqual(await second.json(), { sent: true });
  await events.expect(2);
  events.close();
  const status = await (await browser('GET', `${page}/api/sk/status?sid=${link.sid}`)).json();
  assert.equal(status.state, 'authenticated');
  assert.equal(status.address, phone.address);
  assert.equal((await (await browser('GET', `${page}/me`)).json()).user.address, phone.address);
  step('sign-in: code accepted, the browser is signed in as the phone');
}

// A card request (protocol § 4.6).
{
  const init = await (await browser('POST', `${page}/api/sk/request/init`, { kind: 'card-details', fields: ['exp', 'pan', 'holder'] })).json();
  const link = readLink(init.payloadUrl, '/request', '/sk/request');
  assert.equal(link.kind, 'card-details');
  assert.deepEqual(link.fields, ['holder', 'pan', 'exp']);
  assert.deepEqual(init.fields, link.fields);
  const events = listen(link.sid);
  await events.opened;

  const { masked } = link;
  const first = await post(
    link.endpoint,
    seal(link, requestMeta(link.site, 'sk-data-request', link.sid, link.kind, { fields: link.fields, challenge: CHALLENGE_V2, masked })),
  );
  assert.equal(first.status, 200, await first.clone().text());
  const code = openChallenge(link, await first.text(), 'sk-data-challenge');
  await events.expect(1);
  step(`card request: challenge from ${link.endpoint}, the page is signalled`);

  // The whole record with the CVV, as an app build from before `fields` sends it.
  const record = masked
    ? { holder: 'IV** ****OV', pan: '41** **** **** **11', exp: '1*/*9', cvv: '***', billingAddress: 'Le**** 1' }
    : { holder: 'IVAN IVANOV', pan: '4111 1111 1111 1111', exp: '12/29', cvv: '123', billingAddress: 'Lenina 1' };
  const second = await post(
    link.endpoint,
    seal(link, requestMeta(link.site, 'sk-data', link.sid, link.kind, { fields: link.fields, code, masked }), JSON.stringify(record)),
  );
  assert.equal(second.status, 204, await second.clone().text());
  await events.expect(2);
  events.close();

  const filled = await (await browser('GET', `${page}/api/sk/request/status?sid=${link.sid}`)).json();
  assert.equal(filled.state, 'filled');
  assert.deepEqual(filled.values, { holder: record.holder, pan: record.pan, exp: record.exp });
  assert.equal(filled.sender, phone.address);
  // The page learns about masked values, and only about them.
  assert.equal(filled.masked, masked ? true : undefined);
  assert.equal((await (await browser('GET', `${page}/api/sk/request/status?sid=${link.sid}`)).json()).state, 'expired');
  step(`card request: the page got exactly the three keys it asked for, once${masked ? ' (test mode: masked values, marked)' : ''}`);

  // Refusals the app would see.
  const next = await (await browser('POST', `${page}/api/sk/request/init`, { kind: 'card-details' })).json();
  const other = readLink(next.payloadUrl, '/request', '/sk/request');
  const mismatch = await post(other.endpoint, seal(other, requestMeta(other.site, 'sk-data-request', other.sid, 'login-password')));
  assert.equal(mismatch.status, 400);
  assert.equal((await mismatch.json()).error, 'kind-mismatch');
  const foreign = await post(other.endpoint, seal(other, requestMeta(base ? other.site.split('/')[0] : `${other.site}/elsewhere`, 'sk-data-request', other.sid, other.kind)));
  assert.equal(foreign.status, 400);
  assert.equal((await foreign.json()).error, 'bad-meta');
  step('card request: another kind and another site are refused');
}

// Saving to the vault (protocol § 4.8, a draft).

/** A save request of the page: the link as the app reads it and the page's event stream. */
async function openSave(sample, bound) {
  const res = await browser('POST', `${page}/api/sk/save/init`, { sample });
  assert.equal(res.status, 200, await res.clone().text());
  const init = await res.json();
  const link = readLink(init.payloadUrl, '/save', '/sk/save');
  assert.equal(link.site, target.site);
  assert.equal(link.address, target.serverAddress);
  assert.equal(init.sid, link.sid);
  assert.equal(init.schemeUrl, `sk://save?${init.payloadUrl.split('?')[1]}`);
  assert.equal(init.bound, bound);
  assert.ok(init.expiresInMs > 0 && init.expiresInMs <= init.ttlMs);
  const events = listen(link.sid);
  await events.opened;
  return { init, link, events };
}

const saveStatus = async (sid) => (await browser('GET', `${page}/api/sk/save/status?sid=${sid}`)).json();
const saveEnvelope = (link, type, extra, sender) => post(link.endpoint, seal(link, saveMeta(link.site, type, link.sid, extra), '', sender));

/** Step 2 of the app: the request and the code from the challenge. */
async function askSave(link) {
  const res = await saveEnvelope(link, 'sk-save-request', { challenge: CHALLENGE_V2 });
  assert.equal(res.status, 200, await res.clone().text());
  return openChallenge(link, await res.text(), 'sk-save-challenge');
}

/** The packet envelope: from the address in the link, for this request, and a packet the Node core accepts. */
function openPacket(link, body) {
  const armored = extractArmor(body);
  assert.equal(senderAddressFromArmor(armored), link.address, 'the packet comes from the address in the link');
  const content = decryptEnvelope({ recipient: phone, armored });
  const meta = JSON.parse(content.meta);
  assert.equal(meta.type, 'sk-save');
  assert.equal(meta.data.target, link.site);
  assert.equal(meta.data.sid, link.sid);
  // The same check the Node server runs before it issues a sid.
  checkSavePacket(content.text, link.site);
  const packet = JSON.parse(content.text);
  assert.equal(packet.v, 1);
  return packet.records;
}

const host = target.site.split('/')[0];

// Signed in: the records are bound to the address of the session and go out without a question on the page.
{
  const { init, link, events } = await openSave('gift-card', true);
  assert.equal(init.count, 1);

  // Another profile scans the QR first: refused, the request stays for the right one.
  const stranger = deriveIdentityKeys(generateMnemonic());
  const refused = await saveEnvelope(link, 'sk-save-request', { challenge: CHALLENGE_V2 }, stranger);
  assert.equal(refused.status, 403);
  assert.equal((await refused.json()).error, 'access-denied');
  assert.equal((await saveStatus(link.sid)).state, 'new');

  const code = await askSave(link);
  await events.expect(1);
  const challenged = await saveStatus(link.sid);
  assert.equal(challenged.state, 'challenged');
  assert.equal(challenged.code, undefined, 'a bound request shows no code on the page');

  const wrong = await saveEnvelope(link, 'sk-save-claim', { code: code === '000000' ? '000001' : '000000' });
  assert.equal(wrong.status, 400);
  assert.equal((await wrong.json()).error, 'code-invalid');

  const claim = await saveEnvelope(link, 'sk-save-claim', { code });
  assert.equal(claim.status, 200, await claim.clone().text());
  const records = openPacket(link, await claim.text());
  assert.deepEqual(records, [
    {
      type: `${host}:gift-card`,
      typeName: 'Gift card',
      title: 'Gift card for 30 USD',
      description: 'Name the code at the checkout. Valid until the end of the year.',
      fields: [
        { key: 'number', name: 'Number', value: '4400 1234' },
        { key: 'code', name: 'Code', value: '7QX9-2MLD', type: 'secret' },
        { name: 'Terms', value: 'One purchase.\nNot combined with other cards.', type: 'multiline' },
      ],
    },
  ]);
  await events.expect(2);
  assert.deepEqual(await saveStatus(link.sid), { state: 'delivered', sender: phone.address });
  // The packet is handed over once.
  const again = await saveEnvelope(link, 'sk-save-claim', { code });
  assert.equal(again.status, 409);
  assert.equal((await again.json()).error, 'in-progress');
  step(`save, signed in: the packet from ${link.endpoint} passes checkSavePacket of the Node core, another profile is refused`);

  const done = await saveEnvelope(link, 'sk-save-done', { saved: records.length });
  assert.equal(done.status, 204, await done.clone().text());
  await events.expect(3);
  events.close();
  assert.deepEqual(await saveStatus(link.sid), { state: 'saved', sender: phone.address, saved: 1 });
  step('save, signed in: the page learns the records are in the vault');
}

// Signed in, the app declines after the records arrived.
{
  const { link, events } = await openSave('password', true);
  const code = await askSave(link);
  const claim = await saveEnvelope(link, 'sk-save-claim', { code });
  assert.equal(claim.status, 200, await claim.clone().text());
  const [record] = openPacket(link, await claim.text());
  assert.equal(record.type, 'login-password');
  assert.deepEqual(record.fields.map((f) => [f.key, f.type]), [['login', undefined], ['password', 'secret']]);
  const cancel = await saveEnvelope(link, 'sk-save-cancel');
  assert.equal(cancel.status, 204, await cancel.clone().text());
  await events.expect(3);
  events.close();
  assert.deepEqual(await saveStatus(link.sid), { state: 'cancelled' });
  step('save, signed in: a known type (login-password) is accepted, a decline in the app reaches the page');
}

// Not signed in: the page shows the code of the app and asks before the records go out.
assert.equal((await browser('GET', `${page}/logout`)).status, 302);
assert.equal((await (await browser('GET', `${page}/me`)).json()).user, null);
{
  const { init, link, events } = await openSave('recovery-codes', false);
  assert.equal(init.count, 1);
  const code = await askSave(link);
  await events.expect(1);

  const waiting = await saveEnvelope(link, 'sk-save-claim', { code });
  assert.equal(waiting.status, 202, await waiting.clone().text());
  assert.equal(await waiting.text(), '');
  await events.expect(2);
  const shown = await saveStatus(link.sid);
  assert.equal(shown.state, 'waiting');
  assert.equal(shown.code, code, 'the page shows the code the app got');
  assert.equal(shown.sender, phone.address);
  // The app repeats the claim while the page thinks: nothing changes, nothing is signalled.
  assert.equal((await saveEnvelope(link, 'sk-save-claim', { code })).status, 202);
  await new Promise((resolve) => setTimeout(resolve, 300));
  await events.expect(2);
  step('save, not signed in: the claim waits, the page got the code of the app');

  const approve = await browser('POST', `${page}/api/sk/save/approve`, { sid: link.sid });
  assert.equal(approve.status, 204, await approve.clone().text());
  await events.expect(3);
  assert.equal((await saveStatus(link.sid)).state, 'approved');
  const claim = await saveEnvelope(link, 'sk-save-claim', { code });
  assert.equal(claim.status, 200, await claim.clone().text());
  const [record] = openPacket(link, await claim.text());
  assert.equal(record.type, `${host}:recovery-codes`);
  assert.equal(record.title, undefined);
  assert.equal(record.fields.length, 1);
  assert.match(record.fields[0].value, /^([0-9a-f]{10}\n){5}[0-9a-f]{10}$/);
  await events.expect(4);
  const done = await saveEnvelope(link, 'sk-save-done', { saved: 1 });
  assert.equal(done.status, 204, await done.clone().text());
  await events.expect(5);
  events.close();
  assert.deepEqual(await saveStatus(link.sid), { state: 'saved', sender: phone.address, saved: 1 });
  step('save, not signed in: after "Hand over" on the page the packet passes checkSavePacket of the Node core');
}

// Not signed in, "Decline" on the page: the app that waits is refused.
{
  const { link, events } = await openSave('gift-card', false);
  const code = await askSave(link);
  assert.equal((await saveEnvelope(link, 'sk-save-claim', { code })).status, 202);
  const decline = await browser('POST', `${page}/api/sk/save/decline`, { sid: link.sid });
  assert.equal(decline.status, 204, await decline.clone().text());
  await events.expect(3);
  events.close();
  assert.deepEqual(await saveStatus(link.sid), { state: 'declined' });
  const claim = await saveEnvelope(link, 'sk-save-claim', { code });
  assert.equal(claim.status, 403);
  assert.equal((await claim.json()).error, 'declined');
  step('save, not signed in: "Decline" on the page refuses the app (declined)');

  // What the page cannot get: a sample the service does not know, and another browser's request.
  const nothing = await browser('POST', `${page}/api/sk/save/init`, { sample: 'no-such-sample' });
  assert.equal(nothing.status, 404);
  assert.equal((await nothing.json()).error, 'nothing-to-save');
  const mine = await openSave('password', false);
  mine.events.close();
  const theirs = await fetch(`${page}/api/sk/save/status?sid=${mine.link.sid}`, { headers: { cookie: 'demo_page=another-browser' } });
  assert.equal((await theirs.json()).state, 'expired');
  const foreign = await saveEnvelope({ ...mine.link, site: base ? host : `${mine.link.site}/elsewhere` }, 'sk-save-request');
  assert.equal(foreign.status, 400);
  assert.equal((await foreign.json()).error, 'bad-meta');
  step('save: an unknown sample, another browser and another site get nothing');
}

console.log('cross-check passed');
