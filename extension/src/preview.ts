// Dialogs live in a shadow root so the site's CSS cannot break them.
const CSS = `
.scrim{position:fixed;inset:0;background:rgba(0,0,0,.35);display:flex;align-items:center;justify-content:center;z-index:2147483647;font-family:system-ui,sans-serif;color:#14201B}
.card{background:#fff;border-radius:16px;padding:24px;width:min(640px,92vw);display:flex;flex-direction:column;gap:14px;box-sizing:border-box}
h2{margin:0;font-size:18px}.muted{font-size:13px;color:#55605B}
.cols{display:grid;grid-template-columns:1fr 1fr;gap:12px}
pre{margin:0;padding:12px;border-radius:12px;font:14px/1.5 system-ui;white-space:pre-wrap;word-break:break-word;max-height:200px;overflow:auto}
.before{background:#F6F7F4}.after{background:#E3F3EC}
.row{display:flex;gap:10px;justify-content:flex-end;flex-wrap:wrap}
button{min-height:44px;padding:0 16px;border-radius:10px;border:1px solid #C9D2CC;background:#fff;font:600 14px system-ui;cursor:pointer;color:#14201B}
button.pri{background:#0F6B4F;color:#fff;border:0}button.bad{color:#A4251A}
textarea{font:14px system-ui;padding:10px;border:1px solid #C9D2CC;border-radius:10px;resize:none}`;

function mount(build: (root: ShadowRoot, done: (v: any) => void) => HTMLElement): Promise<any> {
  return new Promise((resolve) => {
    const host = document.createElement('div');
    const root = host.attachShadow({ mode: 'open' });
    const sheet = new CSSStyleSheet(); // constructable sheets are not blocked by page CSP
    sheet.replaceSync(CSS);
    root.adoptedStyleSheets = [sheet];
    const scrim = document.createElement('div');
    scrim.className = 'scrim';
    scrim.append(build(root, (v) => { host.remove(); resolve(v); }));
    root.append(scrim);
    document.documentElement.append(host);
  });
}
const el = (tag: string, cls = '', text = '') => {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text) e.textContent = text; // textContent: user text is never parsed as HTML
  return e;
};
const btn = (label: string, cls: string, onClick: () => void) => {
  const b = el('button', cls, label) as HTMLButtonElement;
  b.addEventListener('click', onClick);
  return b;
};

export function showPreview(p: { original: string; redacted: string; count: number; ms: number }) {
  return mount((_r, done) => {
    const card = el('div', 'card');
    card.setAttribute('role', 'dialog');
    card.append(el('h2', '', `${p.count} secret${p.count > 1 ? 's' : ''} hidden before sending`));
    const cols = el('div', 'cols');
    const a = el('div'); a.append(el('div', 'muted', 'You typed'), el('pre', 'before', p.original));
    const b = el('div'); b.append(el('div', 'muted', 'What will be sent'), el('pre', 'after', p.redacted));
    cols.append(a, b);
    const row = el('div', 'row');
    row.append(
      btn('Edit message', '', () => done('edit')),
      btn('Send original', 'bad', () => done('original')),
      btn('Send protected', 'pri', () => done('send'))
    );
    card.append(cols, el('div', 'muted', `Checked in ${p.ms} ms on this device.`), row);
    return card;
  }) as Promise<'send' | 'edit' | 'original'>;
}

export function showBlock() {
  return mount((_r, done) => {
    const card = el('div', 'card');
    card.append(el('h2', '', 'Your team does not allow sensitive data here'),
      el('div', 'muted', 'Remove the secrets and send, or ask your admin for an exception.'));
    const why = el('textarea') as HTMLTextAreaElement;
    why.rows = 3; why.setAttribute('aria-label', 'Why do you need this?'); why.placeholder = 'Why do you need this?';
    const row = el('div', 'row');
    row.append(
      btn('Cancel', '', () => done({ action: 'cancel' })),
      btn('Remove secrets and send', '', () => done({ action: 'remove' })),
      btn('Request bypass', 'pri', () => done({ action: 'bypass', reason: why.value }))
    );
    card.append(why, row);
    return card;
  }) as Promise<{ action: 'remove' | 'bypass' | 'cancel'; reason?: string }>;
}