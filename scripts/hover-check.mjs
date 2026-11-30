// Install Playwright locally and pass the settings page URL as the first argument.
import { chromium } from 'playwright';
const url = process.argv[2];
const browser = await chromium.launch();
const page = await browser.newPage({ viewport: { width: 1100, height: 900 } });
await page.goto(url);
await page.waitForTimeout(400);

const chipTop = () => page.locator('.chip').evaluate(el => el.getBoundingClientRect().top);
// The masthead claim is convergence, so measure the GAP between the two marks, not one mark's x.
const markGap = () => page.evaluate(() => {
  const c = document.querySelector('.orb .ob.b').getBoundingClientRect();
  const a = document.querySelector('.orb .ob.a').getBoundingClientRect();
  return Math.hypot(a.left - c.left, a.top - c.top);
});
const starTop = () => page.locator('.orb .ob.a').evaluate(el => el.getBoundingClientRect().top);
const railRy = () => page.locator('.orail ellipse').evaluate(el => parseFloat(getComputedStyle(el).ry));

await page.mouse.move(5, 5);
await page.waitForTimeout(1100);
const gapRest = await markGap();
const starRestTop = await starTop();
const ryRest = await railRy();
await page.locator('.sig').scrollIntoViewIfNeeded();
await page.waitForTimeout(300);
const chipRest = await chipTop();

const sig = await page.locator('.sig').boundingBox();
await page.mouse.move(sig.x + 15, sig.y + sig.height / 2);
await page.waitForTimeout(300);
// Sample the tail and eye animations during the greeting.
const tailHover = await page.locator('.c-tail').evaluate(el => getComputedStyle(el).animationName);
const eyeHover = await page.locator('.c-eye').evaluate(el => getComputedStyle(el).animationName);
await page.waitForTimeout(1000);
const chipHover = await chipTop();

await page.mouse.move(5, 5);
await page.locator('.orb').scrollIntoViewIfNeeded();
await page.waitForTimeout(400);
const orb = await page.locator('.orb').boundingBox();
await page.mouse.move(orb.x + orb.width / 2, orb.y + orb.height / 2);
// Halfway through, the asterisk must be OFF the horizontal: travelling along the ellipse, not sliding.
await page.waitForTimeout(450);
const starMidDrop = Math.abs((await starTop()) - starRestTop);
await page.waitForTimeout(900);
const gapHover = await markGap();
const ryHover = await railRy();

const chipRose = chipRest - chipHover;
const tailRest = await page.locator('.c-tail').evaluate(el => getComputedStyle(el).animationName);
console.log(`footer   hovered tail=${tailHover} eye=${eyeHover}; at rest tail=${tailRest}; chip moved ${chipRose.toFixed(1)}px (stands on the line: expect 0)`);
console.log(`orbit    rest_gap=${gapRest.toFixed(1)}px hover_gap=${gapHover.toFixed(1)}px; mid-travel drop ${starMidDrop.toFixed(1)}px; rail ry ${ryRest.toFixed(1)} -> ${ryHover.toFixed(2)}`);
await browser.close();
// Chip greets only when reached for; the orbit starts apart, curves, and finishes as one mark on a flat line.
const ok = Math.abs(chipRose) < 0.5 && tailHover === 'wag' && eyeHover === 'blink' && tailRest === 'none'
  && gapRest > 55 && gapHover < 2 && starMidDrop > 2 && ryRest > 14 && ryHover < 1;
console.log(ok ? 'HOVERS FIRE' : 'HOVER DID NOT FIRE');
process.exit(ok ? 0 : 1);
