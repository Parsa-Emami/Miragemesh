import { test, expect } from '@playwright/test';
import { readFile } from 'node:fs/promises';

const fixture = JSON.parse(await readFile(new URL('../fixtures/miragemesh/C33/positive.json', import.meta.url), 'utf8'));
const initial = fixture.n_minus_1_compatibility.incident_snapshot_v0;
const first = initial.incidents[0];
const second = { ...first, id: `incident-${'e'.repeat(64)}` };

test('refresh returns keyboard focus to the incident table when the open row disappears', async ({ page }) => {
  await page.setViewportSize({ width: 360, height: 800 });
  let snapshot = { ...initial, incidents: [first, second] };
  await page.route('**/api/v1/incidents', route => route.fulfill({ json: snapshot }));
  await page.goto('/#incidents');

  const table = page.getByRole('region', { name: 'Incident table', exact: true });
  const secondOpener = table.getByRole('button', { name: 'Open incident 2', exact: true });
  const detail = page.getByRole('region', { name: 'Selected incident', exact: true });
  const refresh = page.getByRole('button', { name: 'Refresh incidents', exact: true });
  await expect(secondOpener).toBeVisible();
  await secondOpener.press('Enter');
  await expect(detail).toBeFocused();
  await expect(detail).toContainText(second.id);

  snapshot = initial;
  await refresh.press('Enter');
  await expect(secondOpener).toHaveCount(0);
  await expect(detail).toHaveCount(0);
  await expect(table).toBeFocused();
  await expect(table.getByRole('row').nth(1)).toHaveAttribute('aria-selected', 'false');

  // The operator can still deliberately open the surviving incident.
  await page.keyboard.press('Tab');
  await expect(table.getByRole('button', { name: 'Open incident 1', exact: true })).toBeFocused();
  await page.keyboard.press('Enter');
  await expect(detail).toContainText(first.id);
  await expect(detail).toBeFocused();
});
