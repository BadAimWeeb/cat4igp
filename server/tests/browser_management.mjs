// Native Firefox BiDi + Node WebSocket; invoked by https_management.py --browser.
import assert from 'node:assert/strict';
import { spawn, execFileSync } from 'node:child_process';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { once } from 'node:events';

const config = JSON.parse(await readFile(process.argv[2], 'utf8'));
assert.equal(new URL(config.origin).hostname, 'localhost');
assert.equal(new URL(config.origin).protocol, 'https:');
const profile = await mkdtemp(`${tmpdir()}/cat4igp-firefox-`);
let child, ws;
const pending = new Map();
let id = 0;
async function command(method, params = {}) {
  const request = ++id;
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => { pending.delete(request); reject(Error(`BiDi timeout: ${method}`)); }, 15000);
    pending.set(request, response => {
      clearTimeout(timer);
      if (response.type === 'error') reject(Error(`BiDi ${method}: ${response.error}`));
      else resolve(response.result);
    });
    ws.send(JSON.stringify({ id: request, method, params }));
  });
}
try {
  execFileSync('certutil', ['-N', '--empty-password', '-d', `sql:${profile}`], { stdio: 'ignore' });
  execFileSync('certutil', ['-A', '-d', `sql:${profile}`, '-n', 'cat4igp test CA', '-t', 'C,,', '-i', config.ca], { stdio: 'ignore' });
  child = spawn('firefox', ['--headless', '--no-remote', '--profile', profile, '--remote-debugging-port', '0', 'about:blank'], { stdio: ['ignore', 'pipe', 'pipe'] });
  const exited = once(child, 'exit');
  const address = await new Promise((resolve, reject) => {
    const recent = { stdout: '', stderr: '' };
    const fail = message => {
      clearTimeout(timer);
      reject(Error(`${message}\n${recent.stderr}\n${recent.stdout}`));
    };
    const timer = setTimeout(() => fail('Firefox startup timeout'), 45000);
    child.once('error', error => fail(`Firefox startup failed: ${error.message}`));
    child.once('exit', (code, signal) => fail(`Firefox exited during startup (${code ?? signal})`));
    for (const name of ['stdout', 'stderr']) {
      child[name].setEncoding('utf8');
      child[name].on('data', text => {
        recent[name] = (recent[name] + text).slice(-8192);
        const match = recent[name].match(/WebDriver BiDi listening on (ws:\/\/\S+)\s/);
        if (match) { clearTimeout(timer); resolve(match[1]); }
      });
    }
  });
  ws = new WebSocket(`${address}/session`);
  await new Promise((resolve, reject) => { ws.onopen = resolve; ws.onerror = () => reject(Error('BiDi connection failed')); });
  ws.onmessage = event => { const response = JSON.parse(event.data); pending.get(response.id)?.(response); pending.delete(response.id); };
  const session = await command('session.new', { capabilities: { alwaysMatch: { acceptInsecureCerts: false } } });
  assert.equal(session.capabilities.acceptInsecureCerts, false);
  const { context } = await command('browsingContext.create', { type: 'tab' });
  const navigate = url => command('browsingContext.navigate', { context, url, wait: 'complete' });
  async function evaluate(expression) {
    const result = await command('script.evaluate', { expression, target: { context }, awaitPromise: true });
    assert.equal(result.type, 'success', 'browser expression failed (details withheld)');
    return result.result.value;
  }
  assert.equal(new URL(config.cross_origin).hostname, '127.0.0.1');
  await navigate(config.cross_origin); // Both distinct sites have trusted SANs, no TLS bypass.
  await navigate(config.origin);
  async function wait(expression) {
    const deadline = Date.now() + 15000;
    while (!await evaluate(expression)) {
      assert.ok(Date.now() < deadline, 'UI assertion timed out (details withheld)');
      await new Promise(resolve => setTimeout(resolve, 50));
    }
  }
  const click = text => evaluate(`Array.from(document.querySelectorAll('button')).find(b => b.textContent === ${JSON.stringify(text)} || b.getAttribute('aria-label') === ${JSON.stringify(text)}).click()`);
  async function keys(values) {
    await command('input.performActions', { context, actions: [{ type: 'key', id: 'keyboard', actions:
      Array.from(values).flatMap(value => [{ type: 'keyDown', value }, { type: 'keyUp', value }]) }] });
  }
  const tab = () => keys('\uE004');
  const enter = () => keys('\uE007');
  const numberInput = name => `.MuiFormControl-root:has(+ input[name=${name}]) input[type=text]`;
  async function replaceNumber(name, value) {
    await tabTo(numberInput(name), true);
    await command('input.performActions', { context, actions: [{ type: 'key', id: 'keyboard', actions: [
      { type: 'keyDown', value: '\uE009' }, { type: 'keyDown', value: 'a' },
      { type: 'keyUp', value: 'a' }, { type: 'keyUp', value: '\uE009' },
    ] }] });
    await keys('\uE003' + value);
  }
  const numberValue = name => evaluate(`new FormData(document.querySelector('input[name=${name}]').form).get(${JSON.stringify(name)})`);
  async function tabTo(selector, backwards = false) {
    for (let i = 0; i < 40; i++) {
      // Firefox can retain a stale activeElement while its chrome owns focus.
      if (await evaluate(`document.hasFocus() && document.activeElement.matches(${JSON.stringify(selector)})`)) return;
      if (backwards) {
        await command('input.performActions', { context, actions: [{ type: 'key', id: 'keyboard', actions: [
          { type: 'keyDown', value: '\uE008' }, { type: 'keyDown', value: '\uE004' },
          { type: 'keyUp', value: '\uE004' }, { type: 'keyUp', value: '\uE008' },
        ] }] });
      } else await tab();
    }
    assert.fail(`Keyboard could not reach ${selector}`);
  }
  async function labels(selector) {
    assert.equal(await evaluate(`Array.from(document.querySelectorAll(${JSON.stringify(selector)})).every(input =>
      input.labels?.length > 0 && Array.from(input.labels).some(label => label.textContent.trim()))`), true);
  }
  async function outlined(selector) {
    assert.equal(await evaluate(`(() => {
      const input = document.querySelector(${JSON.stringify(selector)});
      const root = input.closest('.MuiOutlinedInput-root');
      const label = input.labels[0];
      const border = getComputedStyle(root.querySelector('.MuiOutlinedInput-notchedOutline'));
      return input.classList.contains('MuiInputBase-input') && label.classList.contains('MuiInputLabel-root') &&
        getComputedStyle(label).position === 'absolute' && border.borderTopStyle === 'solid' &&
        parseFloat(border.borderTopWidth) >= 1 && border.display === 'block' && border.paddingTop === '0px';
    })()`), true, 'MUI floating label and outlined fieldset retain component styles');
  }
  async function tableStyles() {
    assert.equal(await evaluate(`(() => {
      const table = document.querySelector('.inventory table');
      return table.parentElement.classList.contains('MuiTableContainer-root') &&
        getComputedStyle(table.parentElement).overflowX === 'auto' &&
        table.tHead.classList.contains('MuiTableHead-root') && table.tBodies[0].classList.contains('MuiTableBody-root') &&
        Array.from(table.rows).every(row => row.classList.contains('MuiTableRow-root')) &&
        Array.from(table.querySelectorAll('th, td')).every(cell => cell.classList.contains('MuiTableCell-root') &&
          getComputedStyle(cell).paddingTop === '16px' && getComputedStyle(cell).textAlign === 'left' &&
          getComputedStyle(cell).borderBottomStyle === 'solid') &&
        table.querySelector('tbody th').scope === 'row';
    })()`), true, 'MUI table components apply cell alignment, padding and borders');
  }
  async function login() {
    await wait(`!!document.querySelector('input[name=password]')`);
    await labels('.login input');
    assert.equal(await evaluate(`getComputedStyle(document.querySelector('.login button[type=submit]')).backgroundColor`), 'rgb(63, 81, 181)', 'Emotion button styles applied under production CSP');
    await tabTo('input[name=username]');
    await outlined('input[name=username]');
    await wait(`getComputedStyle(document.querySelector('input[name=username]').labels[0]).color === 'rgb(63, 81, 181)'`);
    assert.equal(await evaluate(`document.querySelector('input[name=username]').closest('.MuiOutlinedInput-root').classList.contains('Mui-focused') && getComputedStyle(document.querySelector('input[name=username]').labels[0]).color === 'rgb(63, 81, 181)'`), true, 'focused label uses theme primary');
    await keys(config.username);
    await tab();
    assert.equal(await evaluate(`document.activeElement.name`), 'password');
    await keys(config.password);
    await tab();
    assert.equal(await evaluate(`document.activeElement.textContent`), 'Sign in securely');
    await enter();
    await wait(`!!document.querySelector('.inventory')`);
  }
  const cookies = async () => (await command('storage.getCookies', { filter: { name: '__Host-cat4igp' } })).cookies;
  async function verifyEnrollmentBundle() {
    const field = 'textarea[name=endpoints]';
    const filename = 'cat4igp-enrollment.json';
    const join = `cat4igp-client register-bundle --bundle ./${filename}`;
    await wait(`!!document.querySelector('${field}')`);
    await wait(`document.querySelector('main').getAttribute('aria-busy') === 'false'`);
    const inviteRows = `document.querySelector('.inventory tbody').rows.length`;
    const before = await evaluate(inviteRows);
    await labels(field);
    assert.equal(await evaluate(`document.querySelector('${field}').value`), config.enrollment_endpoints ?? '');
    assert.equal(await evaluate(`Array.from(document.querySelectorAll('.secret label')).find(l => l.textContent === 'Join command').control.value`), join);
    const secretField = label => `Array.from(document.querySelectorAll('.secret label')).find(l => l.textContent === ${JSON.stringify(label)})?.control.value`;
    const setField = (name, value) => evaluate(`(() => {
      const input = document.querySelector(${JSON.stringify(`input[name=${name}]`)});
      Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set.call(input, ${JSON.stringify(value)});
      input.dispatchEvent(new Event('input', { bubbles: true }));
    })()`);
    const linkValue = secretField('Enrollment link');
    const linkCommand = secretField('Link join command');
    const ciphertext = secretField('Encrypted bundle');
    const pasteUpload = new URL('/fixture/paste-upload', config.cross_origin).href;
    const rawPaste = new URL('/fixture/raw-paste?item=one', config.cross_origin).href;
    const fill = async value => {
      await evaluate(`document.querySelector('${field}').focus(); document.querySelector('${field}').select()`);
      await keys(value);
    };
    // Observe the actual blob and download filename without writing the fixture secret to disk.
    await evaluate(`(() => {
      const create = URL.createObjectURL;
      const revoke = URL.revokeObjectURL;
      const anchorClick = HTMLAnchorElement.prototype.click;
      const blobs = new Map();
      URL.createObjectURL = function(blob) {
        const url = create.call(this, blob);
        blobs.set(url, blob);
        return url;
      };
      URL.revokeObjectURL = function(url) {
        if (blobs.delete(url)) window.bundleUrlRevoked = true;
        revoke.call(this, url);
      };
      HTMLAnchorElement.prototype.click = function() {
        const blob = blobs.get(this.href);
        if (!blob) return anchorClick.call(this);
        window.checkBundleDownload = blob.text().then(text => {
          const bundle = JSON.parse(text);
          window.downloadedEnrollmentBundle = bundle;
          const peer = bundle.controller_peer_id;
          const code = document.querySelector('.secret input').value;
          return this.download === '${filename}' && blob.type === 'application/json' &&
            !!peer && !!bundle.private_network_key && !!bundle.controller_signing_key &&
            bundle.invitation_code === code &&
            JSON.stringify(bundle.bootstrap_addresses) === JSON.stringify([
              '/dns4/mesh.example/tcp/4443/p2p/' + peer,
              '/dns6/mesh.example/tcp/4443/p2p/' + peer,
              '/ip6/2001:db8::5/tcp/5050/p2p/' + peer,
            ]) && !JSON.stringify([localStorage, sessionStorage]).includes(bundle.private_network_key) &&
            !document.body.textContent.includes(bundle.private_network_key);
        });
      };
      const clipboardWrite = Clipboard.prototype.writeText;
      Clipboard.prototype.writeText = function(text) {
        window.copiedJoinCommand = text;
        return Promise.resolve();
      };
      const fetch = window.fetch;
      window.fetch = function(input, options) {
        if (input === '/admin/enrollment-link') window.hostedLinkRequest = JSON.parse(options.body);
        if (String(input) === ${JSON.stringify(pasteUpload)}) {
          window.pasteUploadRequest = options;
          return Promise.resolve(new Response(null, { status: 201 }));
        }
        return fetch.call(this, input, options);
      };
      window.decryptEnrollmentFixture = async (blob, secret) => {
        const decode = value => Uint8Array.from(atob(value.replaceAll('-', '+').replaceAll('_', '/')), c => c.charCodeAt(0));
        const envelope = 'cat4igp-bundle-v1';
        const prefix = envelope + '.';
        if (!blob.startsWith(prefix) || !/^[A-Za-z0-9_-]+$/.test(blob.slice(prefix.length)) || !/^[A-Za-z0-9_-]{43}$/.test(secret)) return false;
        const key = await crypto.subtle.importKey('raw', decode(secret), 'AES-GCM', false, ['decrypt']);
        const bytes = decode(blob.slice(prefix.length));
        const json = new TextDecoder().decode(await crypto.subtle.decrypt({
          name: 'AES-GCM', iv: bytes.subarray(0, 12), additionalData: new TextEncoder().encode(envelope),
        }, key, bytes.subarray(12)));
        return JSON.stringify(JSON.parse(json)) === JSON.stringify(window.downloadedEnrollmentBundle);
      };
      window.restoreBundleTest = () => {
        URL.createObjectURL = create;
        URL.revokeObjectURL = revoke;
        HTMLAnchorElement.prototype.click = anchorClick;
        Clipboard.prototype.writeText = clipboardWrite;
        window.fetch = fetch;
        delete window.downloadedEnrollmentBundle;
        delete window.hostedLinkRequest;
        delete window.pasteUploadRequest;
        delete window.decryptEnrollmentFixture;
        delete window.hostedFixtureKey;
        delete window.checkBundleDownload;
        delete window.bundleUrlRevoked;
        delete window.copiedJoinCommand;
        delete window.restoreBundleTest;
      };
    })()`);
    try {
      await click('Copy join command');
      assert.equal(await evaluate('window.copiedJoinCommand === ' + JSON.stringify(join)), true);
      await fill('mesh.example:0');
      await click('Refresh');
      await wait(`document.querySelector('main').getAttribute('aria-busy') === 'false'`);
      assert.equal(await evaluate(`document.querySelector('${field}').value`), 'mesh.example:0');
      await click('Download enrollment bundle');
      await wait(`!!document.querySelector('.secret [role=alert]')`);
      assert.equal(await evaluate('!!window.checkBundleDownload'), false);
      await fill('mesh.example:4443\uE007[2001:db8::5]:5050');
      await click('Download enrollment bundle');
      await wait('!!window.checkBundleDownload');
      assert.equal(await evaluate('window.checkBundleDownload'), true, 'downloaded bundle is bound to the fresh invitation and custom TCP endpoints');
      await wait('!!window.bundleUrlRevoked');
      assert.equal(await evaluate(inviteRows), before, 'bundle download must not create another invite');

      await click('Create one-time enrollment link');
      await wait(`!!(${linkValue})`);
      await click('Copy enrollment link');
      assert.equal(await evaluate(`window.copiedJoinCommand === (${linkValue})`), true);
      await click('Copy link join command');
      assert.equal(await evaluate(`window.copiedJoinCommand === (${linkCommand}) && (${linkCommand}) === "cat4igp-client register-bundle --url '" + (${linkValue}) + "'"`), true);
      assert.equal(await evaluate(`(async () => {
        const link = new URL(${linkValue});
        if (link.origin !== location.origin || link.pathname !== '/admin/enrollment-link/redeem' || link.search ||
            !/^#[A-Za-z0-9_-]{43}\\.[A-Za-z0-9_-]{43}$/.test(link.hash)) return false;
        const [key, token] = link.hash.slice(1).split('.');
        window.hostedFixtureKey = key;
        link.hash = '';
        const options = { method: 'POST', credentials: 'omit', redirect: 'error', cache: 'no-store',
          headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ token }) };
        const response = await fetch(link, options);
        const blob = await response.text();
        const replay = await fetch(link, options);
        return response.ok && replay.status === 404 && response.headers.get('Content-Type').startsWith('text/plain') &&
          response.headers.get('Cache-Control').includes('no-store') &&
          Object.keys(window.hostedLinkRequest).join() === 'blob' && window.hostedLinkRequest.blob === blob &&
          await window.decryptEnrollmentFixture(blob, key);
      })()`), true, 'hosted link redeems once without authentication and decrypts the same enrollment bundle');

      await click('Prepare encrypted paste');
      await wait(`!!(${ciphertext})`);
      await click('Copy encrypted bundle');
      assert.equal(await evaluate(`window.copiedJoinCommand === (${ciphertext}) && !window.pasteUploadRequest && !(${linkValue})`), true);
      await setField('raw_url', 'https://example.test/raw#existing-fragment');
      await click('Create paste link');
      await wait(`document.querySelector('[aria-label="Encrypted enrollment link"] [role=alert]')?.textContent.includes('without credentials or a fragment')`);
      await setField('raw_url', rawPaste);
      await click('Create paste link');
      await wait(`!!(${linkValue})`);
      assert.equal(await evaluate(`(async () => {
        const link = new URL(${linkValue});
        const key = link.hash.slice(1);
        link.hash = '';
        return link.href === ${JSON.stringify(rawPaste)} && key !== window.hostedFixtureKey &&
          !window.pasteUploadRequest && await window.decryptEnrollmentFixture(${ciphertext}, key);
      })()`), true, 'external paste link uses its own key and decrypts the same enrollment bundle');
      await evaluate(`document.querySelector('.secret details').open = true`);
      await setField('upload_url', pasteUpload);
      await click('Upload encrypted bundle');
      await wait(`!!window.pasteUploadRequest`);
      assert.equal(await evaluate(`(() => {
        const req = window.pasteUploadRequest;
        return req.body === (${ciphertext}) && req.method === 'POST' && req.headers['Content-Type'] === 'text/plain' &&
          req.credentials === 'omit' && req.redirect === 'error' && req.referrerPolicy === 'no-referrer' &&
          !req.body.includes(new URL(${linkValue}).hash.slice(1));
      })()`), true, 'explicit paste upload sends only ciphertext with no credentials or redirects');
      assert.equal(await evaluate(inviteRows), before, 'encrypted links must not create another invite');
    } finally {
      await evaluate('window.restoreBundleTest()');
    }
    if (process.argv.includes('--enrollment-bundle')) {
      await click('Dismiss code');
      await wait(`!document.querySelector('.secret')`);
    }
    console.log('PASS browser: enrollment file download, one-time encrypted link decryption/replay, and optional raw paste');
  }
  management: {
  if (process.argv.includes('--enrollment-bundle')) {
    await login();
    await evaluate(`document.querySelector('nav button[aria-label=Invites]').click()`);
    await wait(`!!document.querySelector('select[name=mesh]') && document.querySelector('main').getAttribute('aria-busy') === 'false'`);
    await click('Create invite');
    await verifyEnrollmentBundle();
    break management;
  }
  await wait(`!!document.querySelector('input[name=password]')`);
  assert.equal(await evaluate(`getComputedStyle(document.documentElement).colorScheme`),
    await evaluate(`matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light'`));
  if (await evaluate(`getComputedStyle(document.documentElement).colorScheme === 'light'`)) {
    await tabTo('button[aria-label="Switch to dark mode"]', true);
    await enter();
  }
  await wait(`getComputedStyle(document.documentElement).colorScheme === 'dark'`);
  assert.equal(await evaluate(`getComputedStyle(document.querySelector('.sidebar')).backgroundColor`), 'rgb(18, 18, 18)');
  await outlined('input[name=username]');
  assert.equal(await evaluate(`getComputedStyle(document.querySelector('input[name=username]')).color`), 'rgb(255, 255, 255)', 'dark input text remains readable');
  await tabTo('button[aria-label="Switch to light mode"]');
  await enter();
  await wait(`getComputedStyle(document.documentElement).colorScheme === 'light'`);
  await navigate(config.origin);
  await wait(`!!document.querySelector('input[name=password]')`);
  assert.equal(await evaluate(`localStorage.getItem('cat4igp-theme')`), 'light');
  await login();
  let stored = await cookies();
  assert.equal(stored.length, 1);
  assert.equal(stored[0].secure, true);
  assert.equal(stored[0].httpOnly, true);
  assert.equal(stored[0].sameSite, 'strict');
  assert.equal(stored[0].domain, 'localhost');
  assert.equal(stored[0].path, '/');
  assert.ok(stored[0].expiry > Date.now()/1000 + 850 && stored[0].expiry < Date.now()/1000 + 910);
  assert.equal(await evaluate(`document.cookie.includes('__Host-cat4igp')`), false);
  assert.equal(await evaluate(`fetch('/admin/me').then(r=>r.status)`), 200);
  await navigate(config.cross_origin);
  await tabTo('a');
  await enter();
  await wait(`!!document.body && (document.body.textContent.includes('unauthorized') || document.body.textContent.includes('Unauthorized'))`);
  await navigate(config.cross_origin);
  await tabTo('form button');
  await enter();
  await wait(`!!document.body && document.body.textContent.includes('untrusted origin')`);
  await navigate(config.origin);
  await wait(`!!document.querySelector('.inventory')`);
  assert.equal(await evaluate(`fetch('/admin/me').then(r=>r.status)`), 200, 'cookie retained after cross-site requests');
  const observed = JSON.parse(await evaluate(`fetch('/__observations').then(r=>r.text())`));
  assert.deepEqual(observed, [
    { method: 'GET', path: '/admin/me?cross-site=get', cookie_seen: false, origin: null, status: 401 },
    { method: 'POST', path: '/admin/login?cross-site=post', cookie_seen: false, origin: config.cross_origin, status: 403 },
  ]);
  await navigate(config.origin);
  await wait(`!!document.querySelector('[aria-label="Nodes inventory"]')`);
  await tabTo('a.skip', true);
  await enter();
  assert.equal(await evaluate(`document.activeElement.id === 'main'`), true, 'skip link focuses main');
  assert.equal(await evaluate(`document.querySelector('nav').getAttribute('aria-label')`), 'Inventory views');
  await tabTo('nav button[aria-label="Meshes"]', true);
  await enter();
  await wait(`document.querySelector('[aria-label="Meshes inventory"]').textContent.includes('HTTPS smoke')`);
  assert.equal(await evaluate(`document.activeElement.tagName === 'H1' && document.activeElement.textContent === 'Meshes'`), true);
  await tableStyles();
  await wait(`document.querySelector('main').getAttribute('aria-busy') === 'false'`);
  await wait(`getComputedStyle(document.querySelector('nav button[aria-current=page]')).backgroundColor !== 'rgba(0, 0, 0, 0)'`);
  assert.equal(await evaluate(`(() => {
    const selected = document.querySelector('nav button[aria-current=page]');
    const panel = document.querySelector('.inventory');
    return selected.getAttribute('aria-label') === 'Meshes' && selected.classList.contains('Mui-selected') &&
      !selected.classList.contains('MuiButton-contained') &&
      selected.querySelector('.view-count').getAttribute('aria-label') === 'Meshes count' &&
      getComputedStyle(selected).backgroundColor !== 'rgba(0, 0, 0, 0)' &&
      document.querySelector('.form-grid button[type=submit]').classList.contains('MuiButton-contained') &&
      getComputedStyle(panel).paddingTop === '24px' && getComputedStyle(panel).marginBottom === '24px' &&
      document.querySelector('main').getAttribute('aria-busy') === 'false';
  })()`), true, 'selected navigation, named count, primary submit and theme panel spacing');
  await command('browsingContext.setViewport', { context, viewport: { width: 390, height: 844 }, devicePixelRatio: 1 });
  assert.equal(await evaluate(`getComputedStyle(document.querySelector('.sidebar')).position === 'static' &&
    getComputedStyle(document.querySelector('.inventory')).paddingTop === '16px' &&
    document.documentElement.scrollWidth <= innerWidth &&
    Array.from(document.querySelectorAll('nav button')).every(b => b.getBoundingClientRect().right <= innerWidth)`), true, 'mobile navigation wraps without page overflow');
  await command('browsingContext.setViewport', { context, viewport: { width: 1280, height: 900 }, devicePixelRatio: 1 });
  await labels('input[name=auto]');
  await tabTo('input[name=auto]');
  assert.equal(await evaluate(`(() => {
    const input = document.querySelector('input[name=auto]');
    return input.closest('.MuiSwitch-switchBase').classList.contains('Mui-checked') &&
      getComputedStyle(input.closest('.MuiSwitch-switchBase')).color === 'rgb(63, 81, 181)' &&
      input.labels[0].classList.contains('MuiFormControlLabel-root') &&
      new FormData(input.form).get('auto') === 'on';
  })()`), true, 'MUI checked styling and native switch FormData');
  await keys(' ');
  assert.equal(await evaluate(`!document.querySelector('input[name=auto]').closest('.MuiSwitch-switchBase').classList.contains('Mui-checked') && !new FormData(document.querySelector('input[name=auto]').form).has('auto')`), true);
  assert.equal(await evaluate(`document.querySelector('input[name=mtu]').disabled && !new FormData(document.querySelector('input[name=auto]').form).has('mtu')`), true);
  assert.equal(await evaluate(`document.querySelector(${JSON.stringify(numberInput('mtu'))}).disabled &&
    Array.from(document.querySelectorAll('button[aria-label$="MTU"]')).every(b => b.disabled && b.type === 'button')`), true);
  assert.equal(await evaluate(`(() => {
    const input = document.querySelector(${JSON.stringify(numberInput('mtu'))});
    const root = input.closest('.MuiOutlinedInput-root');
    return root.classList.contains('Mui-disabled') &&
      input.labels[0].classList.contains('Mui-disabled') &&
      Array.from(root.querySelectorAll('button')).every(button =>
        button.classList.contains('Mui-disabled') && getComputedStyle(button).pointerEvents === 'none');
  })()`), true, 'number label and steppers retain native MUI disabled styling');
  await keys(' ');
  for (const [version, mtu] of [[2, 1320], [3, 1100]]) {
    const name = `auto_l2tp_v${version}`;
    await tabTo(`input[name=${name}]`);
    await keys(' ');
    const label = `L2TPv${version} MTU (optional)`;
    const input = `Array.from(document.querySelectorAll('label')).find(l => l.textContent === ${JSON.stringify(label)})?.control`;
    await wait(`!!(${input})`);
    await evaluate(`(${input}).focus()`);
    await keys(String(mtu));
    await tab();
    assert.equal(await numberValue(`${name}_mtu`), String(mtu));
    await tabTo(`input[name=${name}]`, true);
    await keys(' ');
    assert.equal(await evaluate(`new FormData(document.querySelector('input[name=auto]').form).has('${name}_mtu')`), false);
    await tabTo('input[name=auto]', true);
  }
  await labels(numberInput('mtu'));
  await outlined(numberInput('mtu'));
  assert.equal(await evaluate(`(() => {
    const number = document.querySelector(${JSON.stringify(numberInput('mtu'))}).closest('.MuiOutlinedInput-root');
    const text = document.querySelector('input[name=name]').closest('.MuiOutlinedInput-root');
    const adornment = number.querySelector('.MuiInputAdornment-root');
    const [up, down] = adornment.querySelectorAll('button');
    const a = up.getBoundingClientRect(), b = down.getBoundingClientRect();
    return number.classList.contains('MuiInputBase-sizeSmall') &&
      Math.abs(number.getBoundingClientRect().height - 40) < 1 &&
      Math.abs(number.getBoundingClientRect().height - text.getBoundingClientRect().height) < 1 &&
      getComputedStyle(adornment).flexDirection === 'column' &&
      getComputedStyle(adornment).borderLeftWidth === '1px' &&
      getComputedStyle(number).paddingRight === '0px' &&
      up.getAttribute('aria-label') === 'Increase MTU' &&
      down.getAttribute('aria-label') === 'Decrease MTU' &&
      Math.abs(a.x - b.x) < 1 && Math.abs(a.bottom - b.top) < 1 &&
      a.height <= 20 && b.height <= 20 &&
      !!up.querySelector('svg path') && !!down.querySelector('svg path');
  })()`), true, 'small number field matches adjacent text field height');
  await tabTo(numberInput('mtu'));
  await wait(`getComputedStyle(document.querySelector(${JSON.stringify(numberInput('mtu'))}).labels[0]).color === 'rgb(63, 81, 181)'`);
  assert.equal(await evaluate(`(() => {
    const input = document.querySelector(${JSON.stringify(numberInput('mtu'))});
    return input.labels[0].getAttribute('data-shrink') === 'true' &&
      getComputedStyle(input.labels[0]).color === 'rgb(63, 81, 181)' &&
      getComputedStyle(input.closest('.MuiOutlinedInput-root').querySelector('fieldset')).borderTopWidth === '2px';
  })()`), true, 'focused number field uses MUI floating label and outlined focus border');
  await keys('\uE013'); // ArrowUp.
  assert.equal(await numberValue('mtu'), '1421');
  await keys('\uE015'); // ArrowDown.
  assert.equal(await numberValue('mtu'), '1420');
  await tabTo('button[aria-label="Increase MTU"]');
  await enter();
  assert.equal(await numberValue('mtu'), '1421', 'stepper activation does not submit the form');
  await replaceNumber('mtu', '1280');
  await keys('\uE015');
  assert.equal(await numberValue('mtu'), '1280');
  await replaceNumber('mtu', '9000');
  await keys('\uE013');
  assert.equal(await numberValue('mtu'), '9000', 'formatted visible input submits raw digits');
  await replaceNumber('mtu', '');
  assert.equal(await numberValue('mtu'), '');
  assert.equal(await evaluate(`document.querySelector('input[name=mtu]').form.checkValidity()`), false, 'auto MTU is required');
  await replaceNumber('mtu', '1420');
  await tab();
  await tabTo('button[aria-label^="Actions for mesh #"]', true);
  const menuLabel = await evaluate(`document.activeElement.getAttribute('aria-label')`);
  assert.equal(await evaluate(`document.activeElement.disabled`), false, 'mesh action remains enabled');
  await enter();
  await wait(`!!document.querySelector('[role=menuitem]')`);
  assert.equal(await evaluate(`document.activeElement.getAttribute('role')`), 'menuitem');
  assert.equal(await evaluate(`document.querySelector('[role=menu]').getAttribute('aria-label')`), menuLabel);
  await keys('\uE015'); // ArrowDown: native MUI menu navigation.
  await keys('\uE00C'); // Escape: no destructive action.
  await wait(`!document.querySelector('[role=menu]')`);
  assert.equal(await evaluate(`document.activeElement.getAttribute('aria-label')`), menuLabel);
  await click(menuLabel);
  await wait(`!!document.querySelector('[role=menuitem]')`);
  assert.equal(await evaluate(`document.querySelectorAll('[role=menuitem]').length`), 3);
  await evaluate(`Array.from(document.querySelectorAll('[role=menuitem]')).find(b => b.textContent === 'Edit mesh…').click()`);
  await wait(`!!document.querySelector('[role=dialog] input[name=name]')`);
  await wait(`document.activeElement.name === 'name'`);
  assert.equal(await evaluate(`document.querySelector('[role=dialog] input[name=dedicated_wireguard]').disabled`), true);
  assert.equal(await evaluate(`(() => {
    const dialog = document.querySelector('[role=dialog]');
    const save = dialog.querySelector('.MuiDialogActions-root button[type=submit]');
    const cancel = dialog.querySelector('.MuiDialogActions-root button:not([type=submit])');
    return save.form === dialog.querySelector('form') && save.classList.contains('MuiButton-contained') &&
      cancel.classList.contains('MuiButton-text') && !dialog.querySelector('.MuiDialogContent-root button[type=submit]');
  })()`), true, 'dialog footer actions retain native form association and secondary hierarchy');
  await keys('\uE00C');
  await wait(`!document.querySelector('[role=dialog]')`);
  await click(menuLabel);
  await wait(`!!document.querySelector('[role=menuitem]')`);
  await evaluate(`Array.from(document.querySelectorAll('[role=menuitem]')).find(b => b.textContent === 'Manage members').click()`);
  await wait(`!!document.querySelector('select[name=node]')`);
  assert.equal(await evaluate(`document.activeElement.tagName === 'H1' && document.activeElement.textContent.includes('HTTPS smoke')`), true);
  await outlined('select[name=node]');
  assert.equal(await evaluate(`(() => {
    const input = document.querySelector('select[name=node]');
    return input.matches(':disabled') && input.closest('.MuiOutlinedInput-root').classList.contains('Mui-disabled') &&
      input.labels[0].classList.contains('Mui-disabled') && getComputedStyle(input.labels[0]).color === 'rgba(0, 0, 0, 0.38)';
  })()`), true, 'empty node inventory disables native select and MUI label state');
  await click('Back to Meshes');
  await wait(`!!document.querySelector('input[name=auto]')`);
  await tabTo('nav button[aria-label="Invites"]', true);
  await enter();
  await wait(`!!document.querySelector('input[name=max]')`);
  await labels('.form-grid input:not([aria-hidden=true]), .form-grid select');
  await outlined(numberInput('max'));
  await outlined('select[name=mesh]');
  assert.equal(await evaluate(`(() => {
    const select = document.querySelector('select[name=mesh]');
    return select.classList.contains('MuiNativeSelect-select') && select.labels[0].dataset.shrink === 'true' &&
      new FormData(select.form).get('mesh') === '' && select.options[0].textContent === 'Use global default';
  })()`), true, 'native select retains options, empty FormData value and non-overlapping label');
  await tabTo(numberInput('max'));
  await keys('\uE015');
  assert.equal(await numberValue('max'), '0', 'unlimited invite limits cannot step below zero');
  await tabTo('button[aria-label^="Increase Maximum uses"]');
  await enter();
  assert.equal(await numberValue('max'), '1');
  await tabTo('button[aria-label^="Decrease Maximum uses"]');
  await enter();
  assert.equal(await numberValue('max'), '0');
  await replaceNumber('max', '9007199254740991');
  await keys('\uE013');
  assert.equal(await numberValue('max'), '9007199254740991');
  await replaceNumber('max', '');
  await tab();
  assert.equal(await numberValue('max'), '', 'optional blank stays empty, not zero');
  assert.equal(await evaluate(`document.querySelector('input[name=max]').form.checkValidity()`), true);
  await tabTo('input[name=expiry]');
  assert.equal(await evaluate(`document.activeElement.name`), 'expiry');
  await tabTo('.form-grid button[type=submit]');
  await enter();
  await wait(`!!document.querySelector('.secret input')`);
  const invite = await evaluate(`document.querySelector('.secret input').value`);
  assert.ok(typeof invite === 'string' && invite.length > 0);
  await wait(`document.querySelector('.inventory tbody').textContent.includes('Unlimited')`);
  console.log('PASS browser: NumberField keyboard/button integer steps, MTU bounds + required validation, disabled controls omitted from FormData, raw unformatted values, optional blank invite saved as unlimited');
  // Browser-local fixtures; authentication and TLS checks still use the real backend.
  await evaluate(`(() => {
    const original = fetch;
    const inventory = {
      nodes: [1, 2].map(id => ({ id, name: 'Fixture node ' + id, created_at: id === 1 ? '2025-01-02 00:00:00' : '2025-01-01T23:00:00-02:00',
        last_seen: id === 1 ? new Date(Date.now() - 75_000).toISOString().replace('T', ' ').replace('Z', '123') : null })),
      meshes: [1, 2].map(id => ({ id, name: 'Fixture mesh ' + id, auto_wireguard: true, mtu: 1420, fec: id === 2, wireguard_family: id === 2 ? 'ipv6' : 'both' })),
      memberships: [{ node_id: 1, mesh_id: 1 }, { node_id: 2, mesh_id: 2 }], invites: [],
      tunnels: [{ id: 7, node_id_peer1: 2, node_id_peer2: 1, ipv6: false, mtu: 1420, intents: [],
        peer1_answered: 'Answered', peer2_answered: 'RejectedNoIpStack',
        live_peer1: { peer_endpoint: '198.51.100.2:53123', local_bridge: false, last_handshake_ms: Date.now(), reported_at_ms: Date.now(), tx_bytes: '723', rx_bytes: '512' },
        endpoint_peer1: '192.0.2.2:51820', endpoint_peer2: '192.0.2.1:51820', address_peer1: '169.254.1.0', address_peer2: '169.254.1.1' }],
      l2tp_tunnels: [], l2tp_v2_tunnels: []
    };
    window.membershipFixture = { inventory, writes: [], restore: () => { window.fetch = original; } };
    window.fetch = async (path, options) => {
      if (path === '/admin/inventory') return Response.json(inventory);
      if (path === '/admin/actions') {
        const body = JSON.parse(options.body);
        if (!['add_membership', 'remove_membership'].includes(body.action)) throw Error('Unexpected fixture action');
        window.membershipFixture.writes.push({ body, key: options.headers['Idempotency-Key'] });
        if (body.action === 'add_membership') inventory.memberships.push({ node_id: body.node_id, mesh_id: body.mesh_id, group: body.group });
        else inventory.memberships = inventory.memberships.filter(m => m.node_id !== body.node_id || m.mesh_id !== body.mesh_id);
        return Response.json({ committed: true, convergence: 'polling', affected_nodes: [body.node_id] });
      }
      return original(path, options);
    };
  })()`);
  const nav = name => evaluate(`document.querySelector('nav button[aria-label=' + CSS.escape(${JSON.stringify(name)}) + ']').click()`);
  async function manage(label, action) {
    await click(label);
    await wait(`!!document.querySelector('[role=menuitem]')`);
    await evaluate(`Array.from(document.querySelectorAll('[role=menuitem]')).find(b => b.textContent === ${JSON.stringify(action)}).click()`);
  }
  async function add(name, value) {
    await evaluate(`(() => { const select = document.querySelector('select[name=${name}]'); select.value = '${value}'; select.form.requestSubmit(); })()`);
    await wait(`!document.querySelector('.pending') && !document.querySelector('[aria-busy=true]')`);
  }
  const selectValue = (name, value, scope = '') => evaluate(`(() => {
    const select = document.querySelector(${JSON.stringify(`${scope} select[name=${name}]`.trim())});
    select.value = ${JSON.stringify(String(value))};
    select.dispatchEvent(new Event('change', { bubbles: true }));
  })()`);
  async function remove() {
    await manage('Actions for node #1 in mesh #2', 'Remove node #1 from mesh #2');
    await wait(`!!document.querySelector('[role=dialog] #confirmation-warning')`);
    assert.equal(await evaluate(`document.querySelector('[role=dialog] h2').textContent.includes('Remove node #1 from mesh #2')`), true);
    await click('Cancel');
    await wait(`!document.querySelector('[role=dialog]')`);
    assert.equal(await evaluate(`!!document.querySelector('[aria-label="Actions for node #1 in mesh #2"]')`), true);
    await manage('Actions for node #1 in mesh #2', 'Remove node #1 from mesh #2');
    await wait(`!!document.querySelector('[role=dialog] #confirmation-warning')`);
    await click('Confirm');
    await wait(`!document.querySelector('[aria-label="Actions for node #1 in mesh #2"]') && !document.querySelector('.pending')`);
  }
  await click('Refresh');
  await nav('Meshes');
  await wait(`document.querySelector('.inventory tbody')?.textContent.includes('Fixture mesh 2')`);
  assert.equal(await evaluate(`Array.from(document.querySelectorAll('.inventory thead th')).map(c => c.textContent).join(',')`), 'Mesh,Auto WireGuard,Auto OpenVPN,OpenVPN endpoint family,Auto L2TP,Actions');
  assert.equal(await evaluate(`document.querySelector('.inventory tbody tr:first-child td').textContent.trim()`), 'MTU 1420 · IPv4 + IPv6');
  assert.equal(await evaluate(`document.querySelector('.inventory tbody tr:last-child td').textContent.trim()`), 'MTU 1420 · FEC enabled · IPv6');
  await nav('Nodes');
  await wait(`!!document.querySelector('[aria-label="Actions for node #1"]')`);
  assert.equal(await evaluate(`document.querySelector('.inventory tbody time').textContent`), '1 minute ago');
  const sortNode = label => evaluate(`Array.from(document.querySelectorAll('.inventory thead [role=button]')).find(button => button.textContent === ${JSON.stringify(label)}).click()`);
  const firstNode = id => `document.querySelector('.inventory tbody tr:first-child [aria-label="Actions for node #${id}"]') !== null`;
  await sortNode('Node');
  await wait(firstNode(2));
  await sortNode('Last seen');
  await wait(firstNode(1));
  await sortNode('Last seen');
  await wait(firstNode(1));
  assert.equal(await evaluate(`document.querySelector('.inventory thead th[aria-sort]').getAttribute('aria-sort')`), 'descending');
  await sortNode('Created');
  await wait(firstNode(1));
  await sortNode('Created');
  await wait(firstNode(2));
  await sortNode('Node');
  await wait(firstNode(1));
  assert.equal(await evaluate(`document.querySelector('.inventory thead th:nth-child(3)').textContent`), 'Created');
  assert.match(await evaluate(`document.querySelector('.inventory tbody time').getAttribute('datetime')`), /T.*Z$/);
  assert.match(await evaluate(`document.querySelector('.inventory tbody tr:last-child').textContent`), /Not observed/);
  await evaluate(`window.membershipFixture.inventory.nodes[0].last_seen = new Date(Date.now() + 60_000).toISOString()`);
  await click('Refresh');
  await wait(`document.querySelector('.inventory tbody time')?.textContent === 'now' && !document.querySelector('main[aria-busy=true]')`);
  assert.equal(await evaluate(`document.querySelectorAll('nav button').length === 4 && !document.querySelector('nav').textContent.includes('Memberships')`), true);
  await manage('Actions for node #1', 'Manage memberships');
  await wait(`document.activeElement.tagName === 'H1' && document.activeElement.textContent === 'Memberships · Fixture node 1 · #1'`);
  assert.equal(await evaluate(`document.querySelector('.inventory tbody').textContent.includes('Fixture mesh 1') && !document.querySelector('.inventory tbody').textContent.includes('Fixture mesh 2')`), true);
  await labels('select[name=mesh]');
  assert.equal(await evaluate(`Array.from(document.querySelector('select[name=mesh]').options).map(o => o.value).join(',')`), ',2');
  await add('mesh', 2);
  await wait(`document.querySelector('.inventory tbody')?.textContent.includes('Fixture mesh 2')`);
  assert.equal(await evaluate(`document.querySelector('select[name=mesh]').matches(':disabled')`), true);
  await click('Back to Nodes');
  await wait(`document.activeElement.tagName === 'H1' && document.activeElement.textContent === 'Nodes'`);
  await nav('Meshes');
  await manage('Actions for mesh #2', 'Manage members');
  await wait(`document.querySelector('h1')?.textContent === 'Members · Fixture mesh 2 · #2'`);
  await tableStyles();
  await remove();
  assert.equal(await evaluate(`Array.from(document.querySelector('select[name=node]').options).map(o => o.value).join(',')`), ',1');
  await add('node', 1);
  await wait(`!!document.querySelector('[aria-label="Actions for node #1 in mesh #2"]')`);
  await click('Back to Meshes');
  await manage('Actions for mesh #2', 'Manage members');
  await nav('Nodes');
  await wait(`document.querySelector('h1')?.textContent === 'Nodes'`);
  await manage('Actions for node #1', 'Manage memberships');
  await remove();
  const writes = JSON.parse(await evaluate(`JSON.stringify(window.membershipFixture.writes)`));
  assert.deepEqual(writes.map(w => w.body), [
    { action: 'add_membership', mesh_id: 2, node_id: 1 },
    { action: 'remove_membership', mesh_id: 2, node_id: 1 },
    { action: 'add_membership', mesh_id: 2, node_id: 1 },
    { action: 'remove_membership', mesh_id: 2, node_id: 1 },
  ]);
  assert.ok(writes.every(w => /^[0-9a-f-]{36}$/.test(w.key)));
  await nav('Tunnels');
  await wait(`document.querySelector('h1')?.textContent === 'Tunnels'`);
  await wait(`document.querySelector('[role=tabpanel]')?.textContent.includes('198.51.100.2:53123')`);
  assert.match(await evaluate(`document.querySelector('[role=tabpanel]').textContent`), /192\.0\.2\.2:51820.*Running.*198\.51\.100\.2:53123.*TX 723 B.*RX 512 B.*No report/s);
  assert.match(await evaluate(`document.querySelector('[role=tabpanel] tbody tr td:nth-child(3)').textContent`), /Fixture node 2.*Answered.*Fixture node 1.*Rejected: required IP stack unavailable/s);
  assert.equal(await evaluate(`document.querySelector('[role=tab][aria-selected=true]').textContent`), 'WireGuard');
  assert.equal(await evaluate(`!!Array.from(document.querySelectorAll('button')).find(b => b.textContent === 'Add L2TPv2 tunnel')`), false);
  const formData = async () => JSON.parse(await evaluate(`JSON.stringify(Object.fromEntries(new FormData(document.querySelector('[role=dialog] form'))))`));
  async function choose(label, option) {
    await evaluate(`Array.from(document.querySelectorAll('[role=dialog] [role=combobox]')).find(select =>
      select.getAttribute('aria-labelledby')?.split(' ').some(id => document.getElementById(id)?.textContent.startsWith(${JSON.stringify(label)})))
      .dispatchEvent(new MouseEvent('mousedown', { bubbles: true }))`);
    const match = `Array.from(document.querySelectorAll('[role=option]')).find(item => item.textContent === ${JSON.stringify(option)})`;
    await wait(`!!(${match})`);
    await evaluate(`(${match}).click()`);
    await wait(`!document.querySelector('[role=listbox]')`);
  }
  async function closeTunnelDialog() {
    await keys('\uE00C');
    await wait(`!Array.from(document.querySelectorAll('[role=dialog] form')).some(form => form.getClientRects().length > 0 && !form.closest('[aria-hidden=true]'))`);
  }
  assert.equal(await evaluate(`!!document.querySelector('input[name=node_id_peer1]')`), false);
  await click('Add WireGuard tunnel');
  await wait(`!!document.querySelector('[role=dialog] form')`);
  assert.equal((await formData()).mtu, '1420');
  await closeTunnelDialog();
  const assertTunnelEmpty = async protocol => {
    await wait(`document.querySelector('[role=tabpanel] .empty')?.textContent === 'No ${protocol} tunnels recorded.'`);
    assert.equal(await evaluate(`(() => {
      const empty = document.querySelector('[role=tabpanel] .empty');
      const style = getComputedStyle(empty);
      return empty.previousElementSibling.matches('.MuiTableContainer-root') &&
        Math.abs(empty.getBoundingClientRect().top - empty.previousElementSibling.getBoundingClientRect().bottom) <= 1 &&
        style.textAlign === 'center' && style.paddingTop === '32px' && style.marginTop === '0px';
    })()`), true, `${protocol} uses the shared empty-state layout`);
  };
  for (const [version, modeLabel, wireguardOption] of [
    [3, 'Security mode', 'L2TP over WireGuard'],
    [2, 'L2TPv2 security mode', 'L2TPv2 over WireGuard'],
  ]) {
    await click(`L2TPv${version}`);
    assert.equal(await evaluate(`document.querySelector('[role=tabpanel]').getAttribute('aria-labelledby')`), `tunnel-tab-l2tpv${version}`);
    await assertTunnelEmpty(`L2TPv${version}`);
    await click(`Add L2TPv${version} tunnel`);
    await wait(`!!document.querySelector('[role=dialog] form')`);
    assert.equal(await evaluate(`(() => {
      const form = document.querySelector('[role=dialog] form');
      const input = form.elements.udp_port_peer1;
      return !input.closest('details').open && !form.elements.endpoint_peer1.closest('details') &&
        form.elements.accept_unencrypted.required;
    })()`), true, 'generated settings start collapsed without hiding transport or the direct-mode acknowledgement');
    const defaults = await formData();
    for (const peer of [1, 2]) {
      const port = Number(defaults[`udp_port_peer${peer}`]);
      assert.ok(Number.isInteger(port) && port >= 1024 && port <= 65535);
      if (version === 3) {
        assert.match(defaults[`cookie_peer${peer}`], /^[0-9a-f]{16}$/);
        const session = Number(defaults[`session_id_peer${peer}`]);
        assert.ok(Number.isInteger(session) && session >= 1 && session <= 0xffffffff);
      }
    }
    assert.notEqual(defaults.udp_port_peer1, defaults.udp_port_peer2);
    if (version === 2) {
      assert.match(defaults.secret, /^[0-9a-f]{64}$/);
      assert.equal(defaults.address_peer1, '');
      assert.equal(defaults.address_peer2, '');
    }
    await choose(modeLabel, wireguardOption);
    await choose('Underlying WireGuard tunnel', '#7: Fixture node 2 · #2 / Fixture node 1 · #1');
    const underlay = await formData();
    assert.equal(underlay.node_id_peer1, '2');
    assert.equal(underlay.node_id_peer2, '1');
    assert.equal(underlay.endpoint_peer1, undefined);
    assert.equal(underlay.endpoint_peer2, undefined);
    assert.equal(await evaluate(`document.querySelector('[role=dialog] form').checkValidity()`), true,
      'generated values keep the form valid without opening the disclosure');
    if (version === 2) {
      assert.equal(underlay.address_peer1, defaults.address_peer1);
      assert.equal(underlay.address_peer2, defaults.address_peer2);
    }
    await evaluate(`(() => {
      const form = document.querySelector('[role=dialog] form');
      form.querySelector('summary').click();
      form.elements.udp_port_peer1.value = '0';
      form.querySelector('summary').click();
    })()`);
    await click(`Create L2TPv${version} tunnel…`);
    await wait(`!!document.querySelector('[role=dialog] details[open]')`);
    assert.equal(await evaluate(`!!document.querySelector('#confirmation-warning')`), false,
      'an invalid generated setting is revealed rather than submitted');
    await closeTunnelDialog();
  }
  const pin = byte => Array(32).fill(byte).join(':');
  const pinA = pin('aa'), pinB = pin('bb'), rotated = pin('cc');
  await evaluate(`(() => {
    const f = window.membershipFixture;
    const capabilities = { wireguard: true, l2tp_v2: true, l2tp_v3: true, faketcp: true, fec: true, openvpn_dns: true };
    f.inventory.server_features = { ...capabilities, openvpn: { role: 'controller' } };
    [${JSON.stringify(pinA)}, ${JSON.stringify(pinB)}].forEach((fingerprint, i) => {
      const node = f.inventory.nodes[i];
      node.features = { ...capabilities, openvpn: { role: 'client', fingerprint } };
      if (i === 0) {
        node.client_version = '0.2.1-test';
        node.openvpn_listener_ports = { ipv4: [52100, 52103], ipv6: [52101] };
      }
    });
    const fetch = window.fetch;
    window.fetch = async (path, options) => {
      if (path === '/admin/actions') {
        const body = JSON.parse(options.body);
        if (body.action === 'create_auto_openvpn_tunnel') {
          (f.openvpnAutoCreates ??= []).push(body);
          const offset = body.force_duplicate ? 6 : 4;
          (f.inventory.openvpn_tunnels ??= []).push({ id: body.force_duplicate ? 44 : 43,
            listener_node_id: body.node_id_peer1, dialer_node_id: body.node_id_peer2,
            listener_address: '169.254.1.' + offset, dialer_address: '169.254.1.' + (offset + 1),
            listener_bind: null, endpoint: null, device: 'tun', mtu: body.mtu,
            listener_fingerprint: null, dialer_fingerprint: null, endpoint_ipv6: body.ipv6,
            mesh_managed: !body.force_duplicate, manual_auto: true, pending_endpoint: true });
          return Response.json({ committed: true });
        }
        if (body.action === 'delete_openvpn_tunnel') {
          (f.openvpnDeletes ??= []).push(body);
          const rows = f.inventory.openvpn_tunnels;
          const link = rows.find(link => link.id === body.id);
          if (link.mesh_managed) link.manual_auto = false;
          else f.inventory.openvpn_tunnels = rows.filter(link => link.id !== body.id);
          return Response.json({ committed: true });
        }
        if (body.action === 'create_openvpn_tunnel') {
          f.openvpnCreate = body;
          f.inventory.openvpn_tunnels = [{ id: 42, listener_node_id: body.listener_node_id, dialer_node_id: body.dialer_node_id, ...body.link },
            ...f.inventory.openvpn_tunnels.filter(link => link.id !== 42)];
          return Response.json({ committed: true });
        }
        if (body.action === 'update_openvpn_pins') {
          f.openvpnUpdate = body;
          const link = f.inventory.openvpn_tunnels[0];
          [link.listener_fingerprint, link.dialer_fingerprint] = body.fingerprints;
          return Response.json({ committed: true });
        }
      }
      return fetch(path, options);
    };
  })()`);
  await click('Refresh');
  await wait(`!!document.querySelector('#tunnel-tab-openvpn') && !document.querySelector('main[aria-busy=true]')`);
  await nav('Nodes');
  await wait(`document.querySelector('.inventory tbody')?.textContent.includes('0.2.1-test')`);
  assert.deepEqual(JSON.parse(await evaluate(`JSON.stringify(Array.from(document.querySelectorAll('.inventory tbody tr:first-child .MuiChip-label'), chip => chip.textContent))`)), ['WireGuard', 'L2TPv2', 'L2TPv3', 'FakeTCP', 'FEC', 'OpenVPN']);
  assert.match(await evaluate(`document.querySelector('.inventory tbody').textContent`), /Not reported/);
  await nav('Tunnels');
  await wait(`!!document.querySelector('#tunnel-tab-openvpn')`);
  await click('OpenVPN');
  await assertTunnelEmpty('OpenVPN');
  await click('Add OpenVPN tunnel');
  await wait(`!!document.querySelector('[role=dialog] form')`);
  const autoDefaults = await formData();
  assert.equal(autoDefaults.endpoint_family, 'ipv4');
  assert.equal(autoDefaults.mtu, '1500');
  assert.equal('force_duplicate' in autoDefaults, false);
  assert.equal('listener_node_id' in autoDefaults, false);
  assert.equal('bind_address' in autoDefaults, false);
  await choose('Peer 1', 'Fixture node 1 · #1');
  await choose('Peer 2', 'Fixture node 2 · #2');
  await click('Create OpenVPN tunnel…');
  await wait(`document.querySelector('#confirmation-warning')?.textContent.includes('Reuse a matching shareable link')`);
  await click('Confirm');
  const sharedOpenvpn = `Array.from(document.querySelectorAll('[role=tabpanel] tbody tr')).find(row => row.firstElementChild.textContent.startsWith('#43'))`;
  await wait(`(${sharedOpenvpn})?.textContent.includes('Waiting for a reachable IPv4 endpoint') && !document.querySelector('main[aria-busy=true]')`);
  assert.match(await evaluate(`(${sharedOpenvpn}).textContent`), /Mesh-managed.*Manual request.*Fixture node 1.*Fixture node 2.*Listener not assigned/s);
  assert.equal(await evaluate(`(${sharedOpenvpn}).textContent.includes('Update certificate pins')`), false);
  await click('Delete OpenVPN tunnel #43');
  await wait(`document.querySelector('#confirmation-warning')?.textContent.includes('The mesh will continue to manage it')`);
  await click('Confirm');
  await wait(`(${sharedOpenvpn})?.textContent.includes('Mesh-managed') && !(${sharedOpenvpn}).textContent.includes('Manual request') && !document.querySelector('main[aria-busy=true]')`);
  assert.equal(await evaluate(`!!document.querySelector('button[aria-label="Delete OpenVPN tunnel #43"]')`), false);
  await click('Add OpenVPN tunnel');
  await wait(`!!document.querySelector('[role=dialog] input[name=force_duplicate]')`);
  await choose('Peer 1', 'Fixture node 1 · #1');
  await choose('Peer 2', 'Fixture node 2 · #2');
  await choose('Endpoint IP family', 'IPv6');
  await evaluate(`document.querySelector('[role=dialog] input[name=force_duplicate]').click()`);
  await fillOpenvpnField('mtu', '1450');
  await click('Create OpenVPN tunnel…');
  await wait(`document.querySelector('#confirmation-warning')?.textContent.includes('Create a separate link')`);
  await click('Confirm');
  await wait(`!!document.querySelector('button[aria-label="Delete OpenVPN tunnel #44"]') && !document.querySelector('main[aria-busy=true]')`);
  assert.deepEqual(JSON.parse(await evaluate(`JSON.stringify(window.membershipFixture.openvpnAutoCreates)`)), [
    { action: 'create_auto_openvpn_tunnel', node_id_peer1: 1, node_id_peer2: 2, ipv6: false, mtu: 1500, force_duplicate: false },
    { action: 'create_auto_openvpn_tunnel', node_id_peer1: 1, node_id_peer2: 2, ipv6: true, mtu: 1450, force_duplicate: true },
  ]);
  await click('Delete OpenVPN tunnel #44');
  await wait(`!!document.querySelector('#confirmation-warning')`);
  await click('Confirm');
  await wait(`!document.querySelector('button[aria-label="Delete OpenVPN tunnel #44"]') && !document.querySelector('main[aria-busy=true]')`);
  assert.deepEqual(JSON.parse(await evaluate(`JSON.stringify(window.membershipFixture.openvpnDeletes)`)), [
    { action: 'delete_openvpn_tunnel', id: 43 }, { action: 'delete_openvpn_tunnel', id: 44 },
  ]);
  async function chooseFixedOpenvpn() {
    await wait(`!!document.querySelector('[role=dialog] input[name=force_duplicate]')`);
    await choose('Connection mode', 'Advanced: fixed listener and endpoint');
  }
  await click('Add OpenVPN tunnel');
  await chooseFixedOpenvpn();
  assert.equal(await evaluate(`!!document.querySelector('[role=dialog] input[name*=fingerprint]')`), false);
  await choose('Listener', 'Fixture node 1 · #1');
  const portDefaults = await formData();
  assert.deepEqual([portDefaults.bind_port, portDefaults.remote_port], ['52100', '52100']);
  assert.deepEqual(JSON.parse(await evaluate(`(() => {
    const input = document.querySelector('[role=dialog] input[name=bind_port]');
    return JSON.stringify([input.min, input.max]);
  })()`)), ['1', '65535']);
  await choose('Dialer', 'Fixture node 2 · #2');
  const { listener_address, dialer_address } = await formData();
  assert.equal(listener_address, '169.254.1.2');
  const [a, b, c, host] = listener_address.split('.').map(Number);
  assert.equal(host % 2, 0);
  assert.equal(dialer_address, `${a}.${b}.${c}.${host + 1}`);
  async function fillOpenvpnField(name, value, scope = '[role=dialog]') {
    await evaluate(`document.querySelector(${JSON.stringify(`${scope} input[name=${name}]`)}).focus()`);
    await command('input.performActions', { context, actions: [{ type: 'key', id: 'keyboard', actions: [
      { type: 'keyDown', value: '\uE009' }, { type: 'keyDown', value: 'a' },
      { type: 'keyUp', value: 'a' }, { type: 'keyUp', value: '\uE009' },
    ] }] });
    await keys(value);
  }
  await fillOpenvpnField('bind_address', 'listener.example.com');
  await fillOpenvpnField('remote_host', 'vpn.example.com');
  await fillOpenvpnField('bind_port', '52100');
  await fillOpenvpnField('remote_port', '15194');
  await click('Create OpenVPN tunnel…');
  await wait(`document.querySelector('[role=dialog] [role=alert]')?.textContent.includes('literal IP')`);
  assert.equal(await evaluate(`!!document.querySelector('#confirmation-warning')`), false);
  await fillOpenvpnField('bind_address', '0.0.0.0');
  await fillOpenvpnField('bind_port', '65536');
  assert.equal(await evaluate(`document.querySelector('[role=dialog] input[name=bind_port]').validity.rangeOverflow`), true);
  await fillOpenvpnField('bind_port', '52100');
  await choose('Listener', 'Fixture node 2 · #2');
  const legacyPorts = await formData();
  assert.deepEqual([legacyPorts.bind_port, legacyPorts.remote_port], ['', '15194']);
  assert.equal(await evaluate(`document.querySelector('[role=dialog] input[name=bind_port]').disabled`), false);
  await choose('Listener', 'Fixture node 1 · #1');
  await click('Create OpenVPN tunnel…');
  await wait(`!!document.querySelector('#confirmation-warning')`);
  await click('Confirm');
  await wait(`!!window.membershipFixture.openvpnCreate && document.querySelector('[role=tabpanel]').textContent.includes('#42')`);
  const link = JSON.parse(await evaluate(`JSON.stringify(window.membershipFixture.openvpnCreate.link)`));
  assert.deepEqual([link.listener_fingerprint, link.dialer_fingerprint], [pinA, pinB]);
  assert.deepEqual([link.listener_address, link.dialer_address], [listener_address, dialer_address]);
  assert.deepEqual([link.listener_bind, link.endpoint], ['0.0.0.0:52100', 'vpn.example.com:15194']);
  await click('Add OpenVPN tunnel');
  await chooseFixedOpenvpn();
  const nextLink = await formData();
  assert.notEqual(nextLink.listener_address, listener_address);
  assert.notEqual(nextLink.dialer_address, dialer_address);
  await choose('Listener', 'Fixture node 1 · #1');
  await choose('Dialer', 'Fixture node 2 · #2');
  const nextPorts = await formData();
  assert.deepEqual([nextPorts.bind_port, nextPorts.remote_port], ['52103', '52103']);
  await fillOpenvpnField('bind_address', '2001:db8::1');
  const ipv6Ports = await formData();
  assert.deepEqual([ipv6Ports.bind_port, ipv6Ports.remote_port], ['52101', '52101']);
  await fillOpenvpnField('remote_host', '[2001:db8::2]');
  await fillOpenvpnField('listener_address', '198.19.1.8');
  await fillOpenvpnField('dialer_address', '198.19.1.9');
  await fillOpenvpnField('mtu', '9000');
  await click('Create OpenVPN tunnel…');
  await wait(`!!document.querySelector('#confirmation-warning')`);
  await click('Confirm');
  await wait(`document.querySelector('[role=tabpanel]').textContent.includes('[2001:db8::2]:52101') && !document.querySelector('main[aria-busy=true]')`);
  const ipv6Link = JSON.parse(await evaluate(`JSON.stringify(window.membershipFixture.openvpnCreate.link)`));
  assert.deepEqual([ipv6Link.listener_bind, ipv6Link.endpoint], ['[2001:db8::1]:52101', '[2001:db8::2]:52101']);
  assert.deepEqual([ipv6Link.listener_address, ipv6Link.dialer_address], ['198.19.1.8', '198.19.1.9']);
  assert.equal(ipv6Link.mtu, 9000);
  await evaluate(`window.membershipFixture.inventory.nodes[0].features.openvpn.fingerprint = ${JSON.stringify(rotated)}`);
  await click('Refresh');
  await wait(`document.querySelector('[role=tabpanel]').textContent.includes('still uses its saved pins') && !document.querySelector('main[aria-busy=true]')`);
  await click('Update certificate pins…');
  await wait(`!!document.querySelector('#confirmation-warning')`);
  await click('Cancel');
  await wait(`!document.querySelector('[role=dialog]')`);
  assert.equal(await evaluate(`!!window.membershipFixture.openvpnUpdate`), false);
  await click('Update certificate pins…');
  await wait(`!!document.querySelector('#confirmation-warning')`);
  await click('Confirm');
  await wait(`!!window.membershipFixture.openvpnUpdate && !document.querySelector('[role=tabpanel]').textContent.includes('still uses its saved pins') && !document.querySelector('main[aria-busy=true]')`);
  assert.deepEqual(JSON.parse(await evaluate(`JSON.stringify(window.membershipFixture.openvpnUpdate)`)), { action: 'update_openvpn_pins', id: 42, fingerprints: [rotated, pinB] });
  console.log('PASS browser: automatic OpenVPN sharing, separate IPv6 requests and manual removal from mesh links; fixed TCP endpoints, /31 defaults and explicit pin rotation');
  await evaluate(`window.membershipFixture.inventory.meshes.push({ id: 3, name: 'Fixture A/B', topology: 'bipartite', auto_wireguard: true, mtu: 1420, fec: false });`);
  await click('Refresh');
  await nav('Meshes');
  await wait(`document.querySelector('.inventory tbody')?.textContent.includes('Fixture A/B')`);
  await manage('Actions for mesh #3', 'Manage members');
  await wait(`!!document.querySelector('select[name=node]')`);
  await selectValue('node', 2);
  const groupSelect = `document.querySelector('select[name=group]')`;
  assert.equal(await evaluate(`${groupSelect}.form.checkValidity()`), false, 'A/B membership needs an explicit selection');
  assert.match(await evaluate(`${groupSelect}.textContent`), /#3A.*#3B/s);
  await selectValue('group', 'b');
  await click('Add membership');
  await wait(`document.querySelector('.inventory tbody')?.textContent.includes('#3B')`);
  await nav('Nodes');
  await manage('Actions for node #1', 'Manage memberships');
  await wait(`!!document.querySelector('select[name=mesh]')`);
  assert.match(await evaluate(`document.querySelector('select[name=mesh]').textContent`), /#3A.*#3B/s);
  await add('mesh', '3:a');
  await wait(`document.querySelector('.inventory tbody')?.textContent.includes('#3A')`);
  assert.deepEqual(JSON.parse(await evaluate(`JSON.stringify(window.membershipFixture.writes.slice(-2).map(w => w.body))`)), [
    { action: 'add_membership', mesh_id: 3, node_id: 2, group: 'b' },
    { action: 'add_membership', mesh_id: 3, node_id: 1, group: 'a' },
  ]);
  await nav('Tunnels');
  await evaluate(`(() => {
    const f = window.membershipFixture;
    f.savedTunnels = f.inventory.tunnels;
    f.inventory.nodes.push({id: 3, name: 'Filter fixture', created_at: '', last_seen: null});
    f.inventory.tunnels = Array.from({length: 2450}, (_, offset) => ({...f.savedTunnels[0], id: offset + 1, mtu: offset === 2449 ? 1280 : 1420,
      node_id_peer1: offset === 2448 ? 3 : 2, node_id_peer2: offset === 2449 ? 3 : 1}));
    f.savedOpenvpn = f.inventory.openvpn_tunnels;
    f.inventory.openvpn_tunnels = Array.from({length: 26}, (_, offset) => ({...f.savedOpenvpn[0], id: 3000 + offset, dialer_node_id: offset === 25 ? 3 : 2}));
    const l2tp = {node_id_peer1: 1, node_id_peer2: 2, endpoint_peer1: '192.0.2.1', endpoint_peer2: '192.0.2.2',
      udp_port_peer1: 1701, udp_port_peer2: 1702, wireguard_tunnel_id: null, mtu: 1400};
    f.inventory.l2tp_tunnels = Array.from({length: 26}, (_, offset) => ({...l2tp, id: 3100 + offset, construction: 'static',
      session_id_peer1: 1, session_id_peer2: 2, cookie_peer1: '0123456789abcdef', cookie_peer2: '0123456789abcdef', security_mode: 'pure'}));
    f.inventory.l2tp_v2_tunnels = Array.from({length: 26}, (_, offset) => ({...l2tp, id: 3200 + offset, address_peer1: '10.0.0.1', address_peer2: '10.0.0.2', node_id_peer1: offset === 25 ? 3 : 1}));
  })()`);
  await click('Refresh');
  const pagedRows = count => `document.querySelectorAll('[role=tabpanel] tbody tr').length === ${count}`;
  const firstTunnel = id => `document.querySelector('[role=tabpanel] tbody th')?.textContent.trim() === '#${id}'`;
  await wait(`${pagedRows(25)} && ${firstTunnel(1)} && !document.querySelector('main[aria-busy=true]')`);
  await selectValue('tunnel_mesh_filter', '3');
  await wait(`document.querySelector('[role=tabpanel] .MuiTablePagination-displayedRows')?.textContent.endsWith('of ' + (2448).toLocaleString('en-US'))`);
  await selectValue('tunnel_node_filter', '3');
  await wait(`${pagedRows(0)} && document.querySelector('[role=tabpanel] .empty')?.textContent.includes('match the filters')`);
  await click('L2TPv2');
  await wait(`${pagedRows(0)} && document.querySelector('[role=tabpanel] .empty')?.textContent.includes('match the filters')`);
  await selectValue('tunnel_node_filter', '');
  await wait(pagedRows(25));
  await click('WireGuard');
  await selectValue('tunnel_mesh_filter', '');
  await wait(`${pagedRows(25)} && ${firstTunnel(1)}`);
  await click('Go to next page');
  await wait(`${pagedRows(25)} && ${firstTunnel(26)}`);
  await selectValue('tunnel_node_filter', '3');
  await wait(`${pagedRows(2)} && ${firstTunnel(2449)} && !document.querySelector('[role=tabpanel] .MuiTablePagination-root')`);
  await selectValue('tunnel_node_filter', '');
  await wait(`${pagedRows(25)} && ${firstTunnel(1)}`);
  await click('Go to last page');
  await wait(`${pagedRows(25)} && ${firstTunnel(2426)}`);
  const sortTunnel = label => evaluate(`Array.from(document.querySelectorAll('[role=tabpanel] thead [role=button]')).find(button => button.textContent === ${JSON.stringify(label)}).click()`);
  await sortTunnel('Peers');
  await wait(`${pagedRows(25)} && ${firstTunnel(2449)}`);
  await sortTunnel('Peers');
  await wait(`${pagedRows(25)} && ${firstTunnel(1)}`);
  await sortTunnel('MTU');
  await wait(`${pagedRows(25)} && ${firstTunnel(2450)}`);
  await sortTunnel('MTU');
  await wait(`${pagedRows(25)} && ${firstTunnel(1)}`);
  await sortTunnel('Tunnel');
  await sortTunnel('Tunnel');
  await wait(`${pagedRows(25)} && ${firstTunnel(2450)}`);
  await sortTunnel('Tunnel');
  await wait(`${pagedRows(25)} && ${firstTunnel(1)}`);
  await click('Go to last page');
  await wait(firstTunnel(2426));
  await evaluate(`window.membershipFixture.inventory.tunnels.length = 26`);
  await click('Refresh');
  await wait(`${pagedRows(1)} && ${firstTunnel(26)} && !document.querySelector('main[aria-busy=true]')`);
  for (const [protocol, start] of [['L2TPv2', 3200], ['L2TPv3', 3100], ['OpenVPN', 3000]]) {
    await click(protocol);
    await wait(pagedRows(25));
    await click('Go to next page');
    await wait(pagedRows(1));
    await sortTunnel(protocol === 'OpenVPN' ? 'Tunnel' : 'ID');
    await wait(`${pagedRows(25)} && document.querySelector('[role=tabpanel] tbody tr:first-child').firstElementChild.textContent.startsWith('#${start + 25}')`);
  }
  await selectValue('tunnel_node_filter', '3');
  await wait(`${pagedRows(1)} && ${firstTunnel(3025)}`);
  await click('L2TPv3');
  await wait(`${pagedRows(0)} && document.querySelector('[role=tabpanel] .empty')?.textContent === 'No L2TPv3 tunnels for this node.'`);
  assert.equal(await evaluate(`document.querySelector('select[name=tunnel_node_filter]').value`), '3');
  await click('L2TPv2');
  await wait(`${pagedRows(1)} && document.querySelector('[role=tabpanel] tbody td')?.textContent === '#3225'`);
  await selectValue('tunnel_node_filter', '');
  await wait(pagedRows(25));
  await selectValue('tunnel_node_filter', '3');
  await wait(pagedRows(1));
  await evaluate(`(() => {
    const f = window.membershipFixture;
    f.inventory.nodes = f.inventory.nodes.filter(node => node.id !== 3);
    f.inventory.l2tp_v2_tunnels.pop();
  })()`);
  await click('Refresh');
  await wait(`${pagedRows(25)} && document.querySelector('select[name=tunnel_node_filter]').value === '' && !document.querySelector('main[aria-busy=true]')`);
  await evaluate(`(() => {
    const f = window.membershipFixture;
    f.inventory.tunnels = f.savedTunnels;
    f.inventory.openvpn_tunnels = f.savedOpenvpn;
    f.inventory.l2tp_tunnels = [];
    f.inventory.l2tp_v2_tunnels = [];
  })()`);
  await nav('Nodes');
  await wait(`!!document.querySelector('[aria-label="Actions for node #1"]')`);
  await manage('Actions for node #1', 'Manage memberships');
  console.log('PASS browser: node sorting, endpoint filters across tunnel tabs, and pagination on 2450 WireGuard tunnels');
  await evaluate(`window.membershipFixture.inventory.nodes = window.membershipFixture.inventory.nodes.filter(n => n.id !== 1)`);
  await click('Refresh');
  await wait(`document.querySelector('.inventory')?.textContent.includes('This node is no longer available.')`);
  await click('Back to Nodes');
  await evaluate(`window.membershipFixture.restore(); delete window.membershipFixture`);
  console.log('PASS browser: scoped membership fixtures, remaining choices, add/remove bodies + keys, confirmations, back/focus, navigation reset, deleted selection');
  await click('Refresh');
  await nav('Tunnels');
  await assertTunnelEmpty('WireGuard');
  await nav('Meshes');
  await wait(`document.querySelector('[aria-label="Meshes inventory"]')?.textContent.includes('HTTPS smoke') && document.querySelector('main').getAttribute('aria-busy') === 'false'`);
  await manage('Actions for mesh #1', 'Edit mesh…');
  await wait(`!!document.querySelector('[role=dialog] input[name=name]')`);
  await evaluate(`document.querySelector('[role=dialog] input[name=name]').focus()`);
  await keys('\uE010 draft');
  assert.equal(await evaluate(`fetch('/admin/actions', { method: 'POST', headers: { 'Content-Type': 'application/json', 'Idempotency-Key': crypto.randomUUID() },
    body: JSON.stringify({action:'create_mesh',name:'Live from another admin action',auto_wireguard:false,mtu:0}) }).then(r => r.status)`), 200);
  await wait(`document.querySelector('[aria-label="Meshes inventory"]')?.textContent.includes('Live from another admin action')`);
  assert.equal(await evaluate(`document.querySelector('[role=dialog] input[name=name]')?.value`), 'HTTPS smoke draft');
  assert.equal(await evaluate(`document.activeElement.name`), 'name');
  await click('Cancel');
  await wait(`!document.querySelector('[role=dialog]')`);
  console.log('PASS browser: live inventory changes appear without refresh or losing an open draft');
  await evaluate(`document.querySelector('input[name=name]').focus()`);
  await keys('Sharing smoke');
  await click('Create mesh');
  await wait(`document.querySelector('.inventory tbody').textContent.includes('Sharing smoke')`);
  const sharingRow = `Array.from(document.querySelectorAll('.inventory tbody tr')).find(row => row.textContent.includes('Sharing smoke'))`;
  const sharingMenu = await evaluate(`(${sharingRow}).querySelector('button').getAttribute('aria-label')`);
  const editMesh = () => manage(sharingMenu, 'Edit mesh…');
  const dialog = '[role=dialog]';
  async function toggleMeshSetting(name) {
    await evaluate(`document.querySelector('${dialog} input[name=${name}]').focus()`);
    await keys(' ');
  }
  await editMesh();
  await wait(`!!document.querySelector('${dialog} input[name=dedicated_wireguard]')`);
  assert.match(await evaluate(`document.querySelector('${dialog}').textContent`), /Traffic may be interrupted/);
  await toggleMeshSetting('dedicated_wireguard');
  await click('Cancel');
  await wait(`!document.querySelector('${dialog}')`);
  assert.equal(await evaluate(`(${sharingRow}).textContent.includes('Dedicated')`), false);
  await editMesh();
  await wait(`!!document.querySelector('${dialog} input[name=dedicated_wireguard]')`);
  await evaluate(`document.querySelector('${dialog} input[name=name]').focus()`);
  await keys('\uE010'); // End.
  await keys(' edited');
  await toggleMeshSetting('dedicated_wireguard');
  await toggleMeshSetting('fec');
  await toggleMeshSetting('faketcp');
  await evaluate(`Array.from(document.querySelectorAll('${dialog} label')).find(l => l.textContent.startsWith('WireGuard MTU')).control.focus()`);
  await keys('\uE013'); // ArrowUp.
  await tab();
  await click('Save');
  await wait(`(${sharingRow})?.textContent.includes('Sharing smoke edited') && (${sharingRow}).textContent.includes('MTU 1421 · FEC enabled · FakeTCP enabled · Dedicated') && document.querySelector('main').getAttribute('aria-busy') === 'false'`);
  await editMesh();
  await wait(`document.querySelector('${dialog} input[name=dedicated_wireguard]')?.checked`);
  await toggleMeshSetting('dedicated_wireguard');
  await click('Save');
  await wait(`(${sharingRow})?.textContent.includes('MTU 1421 · FEC enabled · FakeTCP enabled · IPv4 + IPv6') && document.querySelector('main').getAttribute('aria-busy') === 'false'`);
  await wait(`!document.querySelector('${dialog}')`);
  const protocolTab = async (name) => {
    const tab = `Array.from(document.querySelectorAll('${dialog} [role=tab]')).find(tab => tab.textContent.trim() === ${JSON.stringify(name)})`;
    await evaluate(`(${tab}).click()`);
    await wait(`(${tab})?.getAttribute('aria-selected') === 'true'`);
  };
  await editMesh();
  await wait(`document.querySelector('${dialog} [role=tab][aria-selected=true]')?.textContent.trim() === 'WireGuard'`);
  await selectValue('wireguard_family', 'ipv6', dialog);
  await protocolTab('L2TP');
  await toggleMeshSetting('auto_l2tp_v2');
  await wait(`!!document.querySelector('${dialog} input[name=auto_l2tp_v2_mtu]')`);
  await evaluate(`Array.from(document.querySelectorAll('${dialog} label')).find(l => l.textContent.startsWith('L2TPv2 MTU')).control.focus()`);
  await keys('1350');
  await tab();
  await toggleMeshSetting('auto_l2tp_v3');
  await protocolTab('WireGuard');
  assert.equal(await evaluate(`document.querySelector('${dialog} select[name=wireguard_family]').value`), 'ipv6');
  await click('Save');
  await wait(`(${sharingRow})?.textContent.includes('IPv6') && (${sharingRow}).textContent.includes('L2TPv2 (MTU 1350) · L2TPv3') && !document.querySelector('${dialog}') && document.querySelector('main').getAttribute('aria-busy') === 'false'`);
  await editMesh();
  await wait(`document.querySelector('${dialog} input[name=auto]')?.checked`);
  await toggleMeshSetting('auto');
  await protocolTab('L2TP');
  assert.equal(await evaluate(`document.querySelector('${dialog} input[name=auto_l2tp_v2]').disabled`), true);
  await click('Save');
  await wait(`(${sharingRow})?.cells[1].textContent.trim() === 'Disabled' && (${sharingRow}).cells[4].textContent.trim() === 'Disabled' && !document.querySelector('${dialog}') && document.querySelector('main').getAttribute('aria-busy') === 'false'`);
  console.log('PASS browser: mesh protocol tabs, combined save, and WireGuard/L2TP disable');
  await evaluate(`document.querySelector('input[name=name]').focus()`);
  await keys('Cross-group smoke');
  await selectValue('topology', 'bipartite');
  await evaluate(`document.querySelector('.form-grid input[name=auto]').focus()`);
  await keys(' ');
  assert.equal(await evaluate(`document.querySelector('.form-grid input[name=auto_openvpn]').getAttribute('role')`), 'switch');
  await evaluate(`document.querySelector('.form-grid input[name=auto_openvpn]').focus()`);
  await keys(' ');
  await selectValue('openvpn_family', 'ipv4');
  assert.equal(await evaluate(`document.querySelector('.form-grid input[name=openvpn_mtu]').value`), '1500');
  await fillOpenvpnField('openvpn_mtu', '9000', '.form-grid');
  await click('Create A/B mesh group');
  const abRow = `Array.from(document.querySelectorAll('.inventory tbody tr')).find(row => row.textContent.includes('Cross-group smoke'))`;
  const autoOpenvpnCell = `(${abRow})?.cells[2]?.textContent.trim()`;
  await wait(`(${abRow})?.textContent.includes('A/B mesh group') && ${autoOpenvpnCell} === 'Enabled · MTU 9000' && !document.querySelector('.pending') && document.querySelector('main').getAttribute('aria-busy') === 'false'`);
  assert.equal(await evaluate(`(${abRow}).cells[3].textContent.trim()`), 'IPv4 only');
  assert.match(await evaluate(`(${sharingRow}).textContent`), /Full-mesh group/);
  assert.equal(await evaluate(`(${abRow}).querySelector('td').textContent.trim()`), 'Disabled');
  const meshId = await evaluate(`Number((${abRow}).querySelector('small').textContent.slice(1))`);
  await manage(`Actions for mesh #${meshId}`, 'Edit mesh…');
  await wait(`document.querySelector('${dialog} h2')?.textContent === 'Edit mesh #${meshId}'`);
  await protocolTab('OpenVPN');
  assert.equal(await evaluate(`document.querySelector('${dialog} input[name=auto_openvpn]')?.checked`), true);
  assert.equal(await evaluate(`document.querySelector('${dialog} select[name=openvpn_family]').value`), 'ipv4');
  assert.equal(await evaluate(`document.querySelector('${dialog} input[name=openvpn_mtu]').value`), '9000');
  await fillOpenvpnField('openvpn_mtu', '4000');
  await selectValue('openvpn_family', 'ipv6', dialog);
  await click('Save');
  await wait(`(${abRow}).cells[3].textContent.trim() === 'IPv6 only' && ${autoOpenvpnCell} === 'Enabled · MTU 4000' && !document.querySelector('${dialog}') && document.querySelector('main').getAttribute('aria-busy') === 'false'`);
  await manage(`Actions for mesh #${meshId}`, 'Edit mesh…');
  await wait(`document.querySelector('${dialog} h2')?.textContent === 'Edit mesh #${meshId}'`);
  await protocolTab('OpenVPN');
  assert.equal(await evaluate(`document.querySelector('${dialog} select[name=openvpn_family]').value`), 'ipv6');
  await selectValue('openvpn_family', 'both', dialog);
  await click('Save');
  await wait(`(${abRow}).cells[3].textContent.trim() === 'IPv4 + IPv6' && !document.querySelector('${dialog}') && document.querySelector('main').getAttribute('aria-busy') === 'false'`);
  await manage(`Actions for mesh #${meshId}`, 'Edit mesh…');
  await wait(`document.querySelector('${dialog} h2')?.textContent === 'Edit mesh #${meshId}'`);
  await protocolTab('OpenVPN');
  await toggleMeshSetting('auto_openvpn');
  await click('Save');
  await wait(`${autoOpenvpnCell} === 'Disabled' && document.querySelector('main').getAttribute('aria-busy') === 'false'`);
  console.log('PASS browser: Auto OpenVPN policy creation, IPv4/IPv6/dual-stack edits and disable');
  await nav('Invites');
  await wait(`!!document.querySelector('select[name=mesh]')`);
  assert.equal(await evaluate(`document.querySelector('select[name=mesh] option[value="${meshId}:b"]').textContent.includes('#${meshId}B')`), true);
  await selectValue('mesh', `${meshId}:b`);
  await click('Create invite');
  await wait(`document.querySelector('.inventory tbody')?.textContent.includes('#${meshId}B')`);
  console.log('PASS browser: Full-mesh and A/B group types, A/B membership selectors in both views, and mesh-scoped invite ID with group suffix');
  await verifyEnrollmentBundle();
  await command('storage.setCookie', { cookie: { name: '__Host-cat4igp', value: { type: 'string', value: config.expired }, domain: 'localhost', path: '/', secure: true, httpOnly: true, sameSite: 'strict', expiry: Math.floor(Date.now()/1000)+900 } });
  assert.ok((await cookies())[0].value.value === config.expired, 'synthetic expired token was not retained');
  assert.equal(await evaluate(`fetch('/admin/me').then(r=>r.status)`), 401);
  await click('Refresh');
  await wait(`!!document.querySelector('input[name=password]') && !document.querySelector('.secret') && !document.querySelector('.inventory')`);
  assert.equal(await evaluate(`document.querySelector('input[name=password]').value`), '');
  await login();
  assert.equal(await evaluate(`!!document.querySelector('.secret')`), false);
  assert.equal(await evaluate(`JSON.stringify([localStorage,sessionStorage]).includes(${JSON.stringify(invite)})`), false);
  assert.equal(await evaluate(`localStorage.length === 1 && localStorage.getItem('cat4igp-theme') === 'light' && sessionStorage.length === 0`), true);
  await click('Sign out');
  await wait(`!!document.querySelector('input[name=password]') && !document.querySelector('.inventory')`);
  assert.equal((await cookies()).length, 0);
  assert.equal(await evaluate(`fetch('/admin/me').then(r=>r.status)`), 401);
  console.log('PASS browser: Firefox trusted isolated NSS CA, localhost + 127.0.0.1 SANs, acceptInsecureCerts=false');
  console.log('PASS browser: distinct-site top-level GET /me 401 and form POST /login 403; session cookie_seen=false for both; POST Origin preserved; same-site session still 200');
  console.log('PASS browser: native BiDi Tab/Enter login + invite submission, associated labels, skip-to-main focus, named nav and view heading focus (not a full accessibility audit)');
  console.log('PASS browser: UI login, inventory, reload session, Secure/HttpOnly/Strict host cookie hidden from document.cookie');
  console.log('PASS browser: retained signed expired JWT rejected 401; refresh clears inventory/invite secret; re-login, theme-only storage, logout clears cookie');
  console.log('PASS browser: system theme default, keyboard dark/light toggle, persisted light reload; row menu Enter/ArrowDown/Escape restores focus');
  console.log('PASS browser: computed MUI outline/label/focus/dark/disabled styles, table component classes + cell styles, native select and checkbox FormData + keyboard checked state');
  console.log('PASS browser: selected list navigation + named counts, responsive wrapping, theme panel spacing, primary/text button hierarchy, rename dialog footer/form association + keyboard Escape');
  }
  await command('session.end');
  ws.close();
  child.kill();
  await exited;
} finally {
  ws?.close();
  if (child && child.exitCode === null && child.signalCode === null) {
    const exited = once(child, 'exit');
    child.kill('SIGKILL');
    await exited;
  }
  await rm(profile, { recursive: true, force: true });
}