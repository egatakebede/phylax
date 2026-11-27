


export {};

const modes = document.querySelectorAll<HTMLInputElement>('input[name="mode"]');
const types = document.querySelectorAll<HTMLInputElement>('input[data-type]');
// ...the rest stays exactly as you have it

chrome.storage.local.get(['mode', 'disabled']).then((s) => {
  const mode = s.mode ?? 'redact';
  const disabled: string[] = s.disabled ?? [];
  modes.forEach((m) => (m.checked = m.value === mode));
  types.forEach((t) => (t.checked = !disabled.includes(t.dataset.type!)));
});

modes.forEach((m) => m.addEventListener('change', () => chrome.storage.local.set({ mode: m.value })));
types.forEach((t) =>
  t.addEventListener('change', () => {
    const disabled = [...types].filter((x) => !x.checked).map((x) => x.dataset.type!);
    chrome.storage.local.set({ disabled });
  })
);
