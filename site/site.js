'use strict';
// Optional convenience only: copy buttons. No network calls and no stored data.
document.documentElement.classList.add('js');
document.querySelectorAll('[data-copy]').forEach(button => {
  button.addEventListener('click', async () => {
    const target = document.getElementById(button.dataset.copy);
    const status = button.nextElementSibling;
    if (!target || !status) return;
    try {
      if (!navigator.clipboard || !window.isSecureContext) throw new Error('Clipboard unavailable');
      await navigator.clipboard.writeText(target.textContent);
      status.textContent = 'Request copied.';
    } catch (_) {
      const range = document.createRange();
      range.selectNodeContents(target);
      const selection = window.getSelection();
      selection.removeAllRanges();
      selection.addRange(range);
      status.textContent = 'Text selected. Use your device’s copy command.';
    }
  });
});
