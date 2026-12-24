// Before the first paint, in front of hn-boot.js: brightness and menu width chosen in KSC 1.6 and older are cookies.
// The shared frame keeps them in localStorage, so the old choice is copied once. The server still draws data-theme from the cookie.
try {
  const root = document.documentElement;
  if (!localStorage.getItem('ksc.theme')) localStorage.setItem('ksc.theme', root.dataset.theme);
  if (!localStorage.getItem('ksc.nav') && /(^|; )nav=mini(;|$)/.test(document.cookie)) localStorage.setItem('ksc.nav', '"rail"');
} catch { /* storage is blocked: the default look */ }
