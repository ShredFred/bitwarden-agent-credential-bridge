// The default suite can run without Playwright. A CI browser matrix entry
// must never degrade to a skipped test or silently pick another browser.
export async function getBrowser(t) {
  const required = process.env.BRIDGE_REQUIRED_BROWSER;
  const engine = required || 'chromium';
  if (!['chromium', 'firefox', 'webkit'].includes(engine)) throw new Error('Unsupported browser');
  try {
    const playwright = await import('playwright');
    const browser = await playwright[engine].launch({ headless: true });
    await browser.close();
    return playwright;
  } catch {
    if (required) throw new Error('Required browser unavailable');
    t.skip('Playwright browser unavailable');
    return null;
  }
}
