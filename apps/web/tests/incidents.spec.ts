import { test, expect } from '@playwright/test';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { mkdtemp, readFile, readdir, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { startLocal } from '../../../scripts/start-local.mjs';

async function localIncidents() {
  const directory = await mkdtemp(join(tmpdir(), 'miragemesh-c22-browser-'));
  try { await promisify(execFile)('go', ['run', './tests/fixtures/miragemesh/C22', directory], { cwd: process.cwd(), timeout: 30000 }); }
  catch (error) { await rm(directory, { recursive: true, force: true }); throw error; }
  const options = { port: 0, incidentView: { stateDir: join(directory, 'state'), segmentsDir: join(directory, 'segments'), maxOperations: 128, maxBytes: 2097152, maxManifestBytes: 131072, maxSegments: 16, maxRecordsPerSegment: 2, maxBytesPerSegment: 32768, rateLimit: 2, windowSeconds: 60 } };
  let running = await startLocal(options);
  return {
    directory,
    base: () => `http://127.0.0.1:${running.server.address().port}`,
    restart: async () => { await running.close(); running = await startLocal(options); },
    close: async () => { await running.close(); await rm(directory, { recursive: true, force: true }); },
  };
}

test('real incident replay escapes source bytes and keyboard triage survives engine restart', async ({ page }, testInfo) => {
  const local = await localIncidents();
  const external: string[] = [];
  page.on('request', request => { if (!request.url().startsWith('http://127.0.0.1:')) external.push(request.url()); });
  const segmentDirectory = join(local.directory, 'segments');
  const segments = (await readdir(segmentDirectory)).filter(name => name.endsWith('.jsonl'));
  const original = await Promise.all(segments.map(name => readFile(join(segmentDirectory, name), 'utf8')));
  try {
    await page.setViewportSize({ width: 360, height: 800 });
    await page.goto(local.base() + '/#incidents');
    const list = page.getByRole('region', { name: 'Incident table', exact: true });
    await expect(list.getByRole('row')).toHaveCount(5);
    await list.getByRole('button', { name: 'Open incident 1', exact: true }).focus();
    await page.keyboard.press('Enter');
    await expect(page.getByRole('region', { name: 'Selected incident' })).toBeFocused();
    await expect(page.getByTestId('event-path')).toHaveText('/<img src=x onerror=globalThis.c22Sentinel=1>');
    await expect(page.locator('.source-trace')).toContainText('segment-00000000000000000001');
    await expect(page.getByRole('region', { name: 'Selected incident' }).locator('img,script')).toHaveCount(0);
    expect(await page.evaluate(() => (globalThis as Record<string, unknown>).c22Sentinel)).toBeUndefined();
    await page.screenshot({ path: testInfo.outputPath('incidents-mobile.png'), fullPage: true });
    await page.getByRole('button', { name: 'Next event', exact: true }).focus();
    await page.keyboard.press('Enter');
    await expect(page.getByTestId('event-path')).toHaveText('/second');
    await page.getByRole('button', { name: 'Replay event 3', exact: true }).focus();
    await page.keyboard.press('Enter');
    await expect(page.getByTestId('event-path')).toHaveText('/third');
    const reason = 'Synthetic review <script>globalThis.c22Sentinel=2</script>';
    await page.getByLabel('Triage reason').fill(reason);
    await page.getByRole('button', { name: 'Save triage', exact: true }).focus();
    await page.keyboard.press('Enter');
    await expect(page.getByRole('region', { name: 'Triage history' })).toContainText(reason);
    await local.restart();
    await page.goto(local.base() + '/#incidents');
    await expect(page.getByRole('region', { name: 'Triage history' }).getByRole('listitem')).toHaveCount(1);
    await expect(page.getByRole('region', { name: 'Triage history' })).toContainText(reason);
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
    expect(await page.evaluate(() => (globalThis as Record<string, unknown>).c22Sentinel)).toBeUndefined();
    expect(await Promise.all(segments.map(name => readFile(join(segmentDirectory, name), 'utf8')))).toEqual(original);
    expect(external).toEqual([]);
  } finally { await local.close(); }
});

test('incident search opens the matching source in the full replay without sending the query', async ({ page }, testInfo) => {
  const local = await localIncidents();
  try {
    await page.setViewportSize({ width: 360, height: 800 });
    await page.goto(local.base() + '/#incidents');
    const table = page.getByRole('region', { name: 'Incident table', exact: true });
    await expect(table.getByRole('row')).toHaveCount(5);
    const requests: string[] = [];
    page.on('request', request => {
      if (request.url() !== local.base() + '/api/engine/health') requests.push(request.url());
    });
    const search = page.getByRole('searchbox', { name: 'Search incidents' });
    await expect(search).toBeVisible();
    await search.fill('  /SeCoNd ');
    await expect(table.getByRole('row')).toHaveCount(3);
    await page.getByLabel('Finding type').selectOption({ label: 'Rate signal' });
    await expect(table.getByRole('row')).toHaveCount(2);
    await expect(table).toContainText('/second');
    await expect(page.getByText('1 of 4 incidents')).toBeVisible();
    await table.getByRole('button').press('Enter');
    await expect(page.getByRole('region', { name: 'Selected incident' })).toBeFocused();
    await expect(page.getByRole('heading', { name: 'Event 2 of 3' })).toBeVisible();
    await expect(page.getByTestId('event-path')).toHaveText('/second');
    await page.getByRole('button', { name: 'Previous event' }).click();
    await expect(page.getByTestId('event-path')).toContainText('c22Sentinel');
    await search.fill('EVENT-03');
    await table.getByRole('button').click();
    await expect(page.getByTestId('event-path')).toHaveText('/third');
    await search.fill('sensor-22');
    await expect(table).toContainText('c22Sentinel');
    await expect(table.locator('img,script')).toHaveCount(0);
    await expect(page.getByRole('region', { name: 'Source event table' }).getByRole('row')).toHaveCount(4);
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
    await page.getByRole('region', { name: 'Incident review queue' }).screenshot({ path: testInfo.outputPath('queue-mobile.png') });
    await search.fill('.*');
    await expect(page.getByText('No incidents match these filters.')).toBeVisible();
    await expect(table).toHaveCount(0);
    await page.getByRole('button', { name: 'Clear filters' }).click();
    await expect(table.getByRole('row')).toHaveCount(5);
    await expect(page.getByTestId('event-path')).toHaveText('/third');
    expect(page.url()).toBe(local.base() + '/#incidents');
    expect(requests).toEqual([]);
  } finally { await local.close(); }
});

test('review queue follows the latest saved status and keeps drafts tied to the open incident', async ({ page }, testInfo) => {
  const local = await localIncidents();
  try {
    await page.goto(local.base() + '/#incidents');
    const table = page.getByRole('region', { name: 'Incident table', exact: true });
    const filter = page.getByLabel('Review status');
    await expect(filter).toBeVisible();
    await filter.selectOption({ label: 'Unreviewed' });
    const reason = page.getByLabel('Triage reason');
    await reason.fill('Check this rate signal');
    await page.getByLabel('Finding type').selectOption({ label: 'Interaction' });
    await expect(table.getByRole('row')).toHaveCount(4);
    await expect(page.getByText('The open replay is outside these results.')).toBeVisible();
    await expect(reason).toHaveValue('Check this rate signal');
    await page.getByLabel('Finding type').selectOption({ label: 'Rate signal' });
    await table.getByRole('button').click();
    await expect(reason).toHaveValue('Check this rate signal');
    await page.getByRole('button', { name: 'Save triage' }).click();
    await expect(page.getByText('No incidents match these filters.')).toBeVisible();
    await filter.selectOption({ label: 'Investigating' });
    await expect(table.getByRole('row')).toHaveCount(2);
    await page.getByLabel('Triage status').selectOption('resolved');
    await reason.fill('Confirmed synthetic traffic');
    await page.getByRole('button', { name: 'Save triage' }).click();
    await expect(page.getByText('No incidents match these filters.')).toBeVisible();
    await filter.selectOption({ label: 'Resolved' });
    await expect(table.getByRole('row')).toHaveCount(2);
    await expect(page.getByRole('region', { name: 'Triage history' }).getByRole('listitem')).toHaveCount(2);
    await page.getByRole('button', { name: 'Clear filters' }).click();
    await expect(table.getByRole('row')).toHaveCount(5);
    await page.getByRole('region', { name: 'Incident review queue' }).screenshot({ path: testInfo.outputPath('queue-desktop.png') });
  } finally { await local.close(); }
});

test('refresh cannot transfer a filtered replay draft to a different incident', async ({ page }) => {
  const local = await localIncidents();
  try {
    await page.goto(local.base() + '/#incidents');
    const detail = page.getByRole('region', { name: 'Selected incident' });
    const id = await detail.locator('.incident-id code').innerText();
    const search = page.getByRole('searchbox', { name: 'Search incidents' });
    await search.fill(id);
    const table = page.getByRole('region', { name: 'Incident table', exact: true });
    await expect(table.getByRole('row')).toHaveCount(2);
    const reason = page.getByLabel('Triage reason');
    await reason.fill('Only for the original incident');
    await page.route('**/api/v1/incidents', async route => {
      const response = await route.fetch();
      const snapshot = await response.json();
      snapshot.incidents = snapshot.incidents.filter((item: { id: string }) => item.id !== id);
      await route.fulfill({ response, json: snapshot });
    }, { times: 1 });
    const refresh = page.getByRole('button', { name: 'Refresh incidents' });
    await refresh.click();
    await expect(page.getByText('0 of 3 incidents')).toBeVisible();
    await expect(detail).toHaveCount(0);
    await expect(page.getByRole('alert')).toContainText('no longer in this snapshot');
    await refresh.click();
    await expect(table.getByRole('row')).toHaveCount(2);
    await expect(detail).toContainText(id);
    await expect(reason).toHaveValue('Only for the original incident');
  } finally { await local.close(); }
});

test('a committed but interrupted triage retries the same key without duplicating history', async ({ page }) => {
  const local = await localIncidents();
  const keys: string[] = [];
  let lost = false;
  try {
    await page.route('**/api/v1/incidents/*/triage', async route => {
      keys.push(route.request().headers()['idempotency-key']);
      const response = await route.fetch();
      expect(response.status()).toBe(202);
      if (!lost) { lost = true; await route.abort('failed'); }
      else { expect((await response.json()).data.replayed).toBe(true); await route.fulfill({ response }); }
    });
    await page.goto(local.base() + '/#incidents');
    await page.getByLabel('Triage reason').fill('Lost response recovery, synthetic.');
    await page.getByRole('button', { name: 'Save triage', exact: true }).click();
    await expect(page.getByRole('alert')).toContainText('unknown');
    await expect(page.getByLabel('Triage reason')).toBeDisabled();
    await page.getByRole('button', { name: 'Retry same triage', exact: true }).click();
    await expect(page.getByRole('region', { name: 'Triage history' }).getByRole('listitem')).toHaveCount(1);
    expect(keys).toHaveLength(2);
    expect(keys[0]).toBe(keys[1]);
  } finally { await local.close(); }
});

test('empty coverage and interrupted reads are explicit and retain a stale snapshot at 360px', async ({ page }) => {
  let interrupted = false;
  await page.route('**/api/v1/incidents', route => interrupted ? route.abort('failed') : route.fulfill({ json: { schema_version: '1', coverage: { complete: false, missing_ordinals: [{ after: 1, before: 3 }], incomplete_segments: 1 }, unprojected_events: 1, rate_limit: 2, window_seconds: 60, incidents: [] } }));
  await page.setViewportSize({ width: 360, height: 800 });
  await page.goto('/#incidents');
  await expect(page.getByText('No incidents in the projected segments.')).toBeVisible();
  await expect(page.getByRole('region', { name: 'Evidence coverage' })).toContainText('incomplete');
  interrupted = true;
  await page.getByRole('button', { name: 'Refresh incidents' }).click();
  await expect(page.getByRole('alert')).toContainText('stale');
  await expect(page.getByText('No incidents in the projected segments.')).toBeVisible();
  interrupted = false;
  await page.getByRole('button', { name: 'Refresh incidents' }).click();
  await expect(page.getByRole('alert')).toHaveCount(0);
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
});

test('incidents explains the disabled engine at 360px without egress', async ({ page }) => {
  const external: string[] = [];
  page.on('request', request => { if (!request.url().startsWith('http://127.0.0.1:')) external.push(request.url()); });
  await page.setViewportSize({ width: 360, height: 800 });
  await page.goto('/#incidents');
  await expect(page.getByRole('heading', { name: 'Incident replay and triage.' })).toBeVisible();
  await expect(page.getByRole('alert')).toContainText('unavailable');
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
  expect(external).toEqual([]);
});

test('incidents rejects an invalid response without presenting it as empty', async ({ page }) => {
  await page.route('**/api/v1/incidents', route => route.fulfill({ json: { schema_version: '2', incidents: [] } }));
  await page.goto('/#incidents');
  await expect(page.getByRole('alert')).toContainText('invalid');
  await expect(page.getByText('No incidents in the projected segments.')).toHaveCount(0);
});
