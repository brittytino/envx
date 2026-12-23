'use strict';
/* Dark, light, or whatever the device uses. Loaded before anything is drawn, so that the page never flashes. */
const THEMES = { dark: 'Dark', light: 'Light', auto: 'Same as my device' };
const systemLight = matchMedia('(prefers-color-scheme: light)');
function theme(set) {
  if (set) { try { localStorage.setItem('envx.theme', set); } catch { /* private window: it lasts until the page closes */ } }
  let t = set; if (!t) { try { t = localStorage.getItem('envx.theme'); } catch { /* fine */ } }
  if (!THEMES[t]) t = 'dark';
  const light = t === 'light' || (t === 'auto' && systemLight.matches);
  document.documentElement.dataset.theme = light ? 'light' : 'dark';
  document.querySelector('meta[name=theme-color]').content = light ? '#e8decb' : '#0d0806';
  return { choice: t, light };
}
theme();
systemLight.addEventListener('change', () => theme());
