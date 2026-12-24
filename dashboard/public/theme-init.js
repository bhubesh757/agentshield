// Applies the saved theme before first paint (external file so CSP script-src 'self' holds).
try {
  if (sessionStorage.getItem('agentshield.theme') === 'light') {
    document.documentElement.dataset.theme = 'light';
    document.documentElement.classList.remove('dark');
  }
} catch (e) {
  /* storage unavailable */
}
