declare const el: HTMLElement;
declare const value: string;
declare const sanitizer: { bypassSecurityTrustHtml(v: string): unknown };
declare const marker: { bindPopup(v: unknown): unknown };
declare function createElement(type: string, props: object): unknown;
declare const props: Record<string, unknown>;

// ruleid: no-raw-html-sink
el.innerHTML = value;

// ruleid: no-raw-html-sink
el.insertAdjacentHTML('beforeend', value);

// ruleid: no-raw-html-sink
sanitizer.bypassSecurityTrustHtml(value);

// ruleid: no-raw-html-sink
marker.bindPopup("<b>alert</b>");

// ruleid: no-raw-html-sink
createElement('div', { dangerouslySetInnerHTML: { __html: value } });

// ruleid: no-raw-html-sink
props.dangerouslySetInnerHTML = { __html: value };

// ruleid: no-raw-html-sink
props['dangerouslySetInnerHTML'] = { __html: value };

// ok: no-raw-html-sink
el.textContent = value;

// ok: no-raw-html-sink
marker.bindPopup(() => el);

// ok: no-raw-html-sink
const note = 'Never use dangerouslySetInnerHTML here.';
// ok: no-raw-html-sink
el.textContent = note; // dangerouslySetInnerHTML is banned by this rule
