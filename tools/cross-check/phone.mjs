// Cross-check of the two server implementations: the Node core
// (@paymastech/sk-login-core) plays the Secret Keeper app against a running
// .NET demo. It reads the links the .NET server issues the way the app does
// (site, address, sid, kind, fields from the query), derives the endpoints
// from the site (https://<site>/sk/login, https://<site>/sk/request),
// encrypts and decrypts with the Node cryptography, and completes a sign-in
// and a card request.
//
//   dotnet run --project examples/AspNetCoreDemo            (SK_SITE, SK_PATH_BASE as needed)
//   node tools/cross-check/phone.mjs http://127.0.0.1:5000 [/my_application]
//
// The first argument is where the demo listens, the second the path the
// application is mounted under (empty for the root of the host). The script
// posts to that local origin instead of https://<host>: everything after
// the host comes from the site in the link.
// SK_LOGIN_CORE: path to the built core (default ../sk_login/packages/core/dist/index.js).

import assert from 'node:assert/strict';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

const [origin, base = ''] = process.argv.slice(2);
if (!origin) {
  console.error('usage: node tools/cross-check/phone.mjs <origin> [<path of the application>]');
  process.exit(2);
}
const corePath = process.env.SK_LOGIN_CORE ?? path.resolve(import.meta.dirname, '../../../sk_login/packages/core/dist/index.js');
const core = await import(pathToFileURL(corePath).href);
const {
  CHALLENGE_V2,
  decryptEnvelope,
  deriveIdentityKeys,
  encryptEnvelope,
  extractArmor,
  generateMnemonic,
  loginMeta,
  normalizeSite,
  requestMeta,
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
    endpoint: `${origin}${sitePath}${endpoint}`,
  };
}

const post = (endpoint, armored) => fetch(endpoint, { method: 'POST', headers: { 'content-type': 'text/plain; charset=utf-8' }, body: armored });
const seal = (link, meta, plaintext = '') => encryptEnvelope({ sender: phone, recipientAddress: link.address, plaintext, meta });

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

console.log(`cross-check against ${page}/ (Node core as the app, ${phone.address.slice(0, 12)}…)`);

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

  const first = await post(link.endpoint, seal(link, loginMeta(link.site, 'sk-login', link.sid, CHALLENGE_V2)));
  assert.equal(first.status, 200, await first.clone().text());
  const code = openChallenge(link, await first.text(), 'sk-login-challenge');
  step(`sign-in: challenge from ${link.endpoint}`);

  const second = await post(link.endpoint, seal(link, loginMeta(link.site, 'sk-login-code', link.sid), code));
  assert.equal(second.status, 200, await second.clone().text());
  assert.deepEqual(await second.json(), { sent: true });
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

  const { masked } = link;
  const first = await post(
    link.endpoint,
    seal(link, requestMeta(link.site, 'sk-data-request', link.sid, link.kind, { fields: link.fields, challenge: CHALLENGE_V2, masked })),
  );
  assert.equal(first.status, 200, await first.clone().text());
  const code = openChallenge(link, await first.text(), 'sk-data-challenge');
  step(`card request: challenge from ${link.endpoint}`);

  // The whole record with the CVV, as an app build from before `fields` sends it.
  const record = masked
    ? { holder: 'IV** ****OV', pan: '41** **** **** **11', exp: '1*/*9', cvv: '***', billingAddress: 'Le**** 1' }
    : { holder: 'IVAN IVANOV', pan: '4111 1111 1111 1111', exp: '12/29', cvv: '123', billingAddress: 'Lenina 1' };
  const second = await post(
    link.endpoint,
    seal(link, requestMeta(link.site, 'sk-data', link.sid, link.kind, { fields: link.fields, code, masked }), JSON.stringify(record)),
  );
  assert.equal(second.status, 204, await second.clone().text());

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

console.log('cross-check passed');
