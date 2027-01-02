// The course: large view of a diagram for a classroom (left/right = step, Esc = close) and the lesson list.
(() => {
  const dialog = document.querySelector('[data-big-dialog]');
  if (!dialog) return;
  const slot = dialog.querySelector('[data-big-slot]');
  let home, back;
  document.querySelectorAll('[data-big]').forEach(b => {
    b.hidden = false; // without a script there is no large view, so there is no button either
    b.addEventListener('click', () => {
      const box = b.parentElement.querySelector('.viz-box');
      home = b.parentElement; back = b;
      slot.append(box); // the same diagram moves, so its step and its buttons stay
      dialog.showModal();
      dialog.querySelector('[data-step-next]')?.focus();
    });
  });
  dialog.addEventListener('close', () => { home.append(...slot.children); back.focus(); });
  dialog.querySelector('[data-big-close]').addEventListener('click', () => dialog.close());
  dialog.addEventListener('keydown', e => {
    const to = { ArrowLeft: '[data-step-prev]', ArrowRight: '[data-step-next]' }[e.key];
    if (!to) return;
    e.preventDefault();
    slot.querySelector(to)?.click();
  });
  document.querySelector('[data-lesson-jump]')?.addEventListener('change', e => { location.href = e.target.value; });
})();

(() => {
  const form = document.querySelector('[data-work-draft]');
  if (!form) return;
  const key = 'ksc.academy.draft.' + form.dataset.workDraft;
  const fields = [...form.querySelectorAll('[data-draft]')];
  try {
    const draft = JSON.parse(sessionStorage.getItem(key) || '{}');
    fields.forEach(field => {
      if (typeof draft[field.name] === 'string') field.value = draft[field.name];
    });
    form.addEventListener('input', () => {
      sessionStorage.setItem(key, JSON.stringify(Object.fromEntries(fields.map(field => [field.name, field.value]))));
    });
    form.addEventListener('submit', () => sessionStorage.removeItem(key));
  } catch { /* Browser storage is optional. The saved worksheet is still available. */ }
})();
