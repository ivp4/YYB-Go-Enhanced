// Standalone Playwright regression. Serve local assets and mock every API call.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const {chromium} = require('playwright');

const resource = path.join(__dirname, '../resource');
const qr = '<svg xmlns="http://www.w3.org/2000/svg" width="50" height="50"/>';
async function check(browser, link, multi, status, upstreamCode) {
  const page = await browser.newPage({viewport: {width: 390, height: 900}});
  const errors = [];
  page.on('pageerror', error => errors.push(error.message));
  let confirms = 0;
  await page.route('**/*', route => {
    const {pathname} = new URL(route.request().url());
    const ok = data => route.fulfill({json: {code: 0, data}});
    if (pathname === '/scan' || pathname === '/a/demo') {
      const template = link ? 'account-link.html' : 'scan.html';
      const html = fs.readFileSync(path.join(resource, 'templates', template), 'utf8');
      return route.fulfill({contentType: 'text/html', body: html.replace('__YYB_PC_LOGIN_ENABLED__', 'false')});
    }
    if (pathname.startsWith('/static/')) return route.fulfill({path: path.join(resource, pathname)});
    if (pathname === '/api/scan-settings') return ok({effective: 'appstore'});
    if (pathname === '/api/proxy-profiles') return ok([]);
    if (pathname.endsWith('/meta')) return ok({product: 'appstore', allow_multi_channel: multi, expires_at: Math.floor(Date.now()/1000) + 600});
    if (pathname.endsWith('/qr')) return ok({session_id: route.request().postDataJSON().product, image_url: '/image'});
    if (pathname.endsWith('/image')) return route.fulfill({contentType: 'image/svg+xml', body: qr});
    if (pathname.endsWith('/poll')) return ok({status: pathname.endsWith('/appstore/poll') ? 'authorized' : 'pending'});
    if (pathname.endsWith('/confirm')) {
      confirms++;
      const data = {retryable: false, oauth_callback: {http_status: status, upstream_code: upstreamCode}};
      // Cover both the previous diagnostic build and the terminal denial response.
      const msg = multi ? 'buffer not ready: OAuth callback did not set required cookies' : `OAuth callback denied (HTTP ${status})`;
      return route.fulfill({status: 409, json: {code: 409, msg, data}});
    }
    return ok({});
  });
  await page.goto('https://test.invalid' + (link ? '/a/demo' : '/scan' + (multi ? '?multi=1' : '')));
  const selector = link ? (multi ? '[data-product=appstore] .state' : '#state')
                        : (multi ? '[data-product=appstore] .multi-line' : '#status');
  const message = page.locator(selector);
  await message.filter({hasText: '已停止自动重试'}).waitFor({timeout: 8000});
  const text = await message.innerText();
  assert.match(text, new RegExp(`微信已确认授权.*应用宝.*HTTP ${status}.*未保存账号`));
  assert.doesNotMatch(text, /重新生成|buffer not ready/);
  assert.equal(text.includes('-107 RC_NO_AUTH_ERR'), upstreamCode === -107);
  assert.deepEqual(await page.evaluate(() => {
    const error = {status: 409, data: {retryable: false, oauth_callback: {http_status: 403}}};
    return [scanDenialMessage(error, {city_code: 'demo'}), scanDenialMessage({status: 409, data: null}),
      scanDenialMessage({status: 409, data: {retryable: false, oauth_callback: {http_status: 500}}})];
  }), ['', '', '']);
  await page.waitForTimeout(1800); // one full confirmation retry interval
  assert.equal(confirms, 1, selector);
  assert.deepEqual(errors, []);
  await page.close();
}
(async () => {
  const browser = await chromium.launch({executablePath: process.env.YYB_TEST_CHROME});
  try {
    await Promise.all([check(browser, false, false, 403, -107), check(browser, false, true, 401),
      check(browser, true, false, 401), check(browser, true, true, 403)]);
    console.log('PASS callback denials on console and link pages, single and multi channel');
  } finally { await browser.close(); }
})().catch(error => { console.error(error); process.exitCode = 1; });
