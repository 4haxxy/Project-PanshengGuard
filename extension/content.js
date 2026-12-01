/**
 * Runs inside Gmail. Finds the open message, adds a scan button to it, marks up
 * the words that triggered the verdict, and draws the result banner in place.
 *
 * Gmail renders everything client-side and reuses DOM nodes as you move between
 * messages, so there is no page load to hook. This watches for the message body
 * appearing and attaches once per message.
 *
 * The selectors below are Gmail's obfuscated class names. They have been stable
 * for years but are not a public API, and Google can change them without notice
 * - hence SELECTORS holding several candidates for each thing, and the paste box
 * in the popup as a fallback that does not depend on the DOM at all.
 */

const SELECTORS = {
  // Message body. a3s is the long-standing class on the rendered mail body.
  body: ['div.a3s.aiL', 'div.a3s', 'div[data-message-id] div.ii'],
  // Subject line of the open conversation.
  subject: ['h2.hP', 'div.ha h2', '[data-thread-perm-id] h2'],
  // The container a whole message sits in, used as the anchor for the banner.
  message: ['div.adn.ads', 'div[data-message-id]', 'div.gs'],
  // Sender's name in a message header; Gmail keeps the address in `email`.
  sender: ['span.gD[email]', 'h3.iw span[email]'],
};

/**
 * Score presentation — CVSS-style, matching the website report.
 *
 * Two scores, both straight from the API and shown on one decimal out of 10:
 *   phishing probability  = probability (%) / 10
 *   sophistication score  = sophistication_score (0-100) / 10
 * with the CVSS v3 severity bands: None 0.0 · Low 0.1-3.9 · Medium 4.0-6.9 ·
 * High 7.0-8.9 · Critical 9.0-10.0. Display conversion only; scoring is
 * untouched.
 *
 * Banner weight still follows severity (of the phishing probability): Low or
 * None is a quiet card with the reasoning tucked behind a summary line.
 */
const SEVERITY = [
  { test: (v) => v <= 0, cls: 'pg-band-low',      name: 'None',     compact: true  },
  { test: (v) => v < 4,  cls: 'pg-band-low',      name: 'Low',      compact: true  },
  { test: (v) => v < 7,  cls: 'pg-band-moderate', name: 'Medium',   compact: false },
  { test: (v) => v < 9,  cls: 'pg-band-high',     name: 'High',     compact: false },
  { test: () => true,    cls: 'pg-band-critical', name: 'Critical', compact: false },
];
const BAND_CLASSES = ['pg-band-low', 'pg-band-moderate', 'pg-band-high', 'pg-band-vhigh', 'pg-band-critical'];

function cvssFromPercent(percent) {
  const value = Number(percent);
  if (!Number.isFinite(value)) return 0;
  return Math.max(0, Math.min(10, Math.round(value) / 10));
}

function severityFor(v) {
  return SEVERITY.find((s) => s.test(v));
}

const SVG_NS = 'http://www.w3.org/2000/svg';

/**
 * PanshengGuard icon, as in the site's favicon: the sitting figure, shield and
 * rod in white on the brand tile. Built as DOM nodes (no innerHTML inside Gmail).
 */
function brandMark() {
  const svg = document.createElementNS(SVG_NS, 'svg');
  svg.setAttribute('viewBox', '-40 -19 600 600');
  svg.setAttribute('aria-hidden', 'true');
  const line = { fill: 'none', stroke: '#FFFFFF', 'stroke-linecap': 'round', 'stroke-linejoin': 'round' };
  [
    ['rect', { x: '-40', y: '-19', width: '600', height: '600', rx: '135', fill: '#1D4ED8' }],
    ['path', { ...line, d: 'M155 272 478 40', 'stroke-width': '26' }],
    ['path', { ...line, d: 'M478 40V420', 'stroke-width': '12' }],
    ['circle', { ...line, cx: '123', cy: '125', r: '34', 'stroke-width': '26' }],
    ['path', { ...line, d: 'M123 160V286H258L298 358', 'stroke-width': '28' }],
    ['path', { ...line, d: 'M125 208 186 238 160 268M128 230 172 254', 'stroke-width': '24' }],
    ['path', { d: 'M22 295H290V380C290 450 232 497 156 522C80 497 22 450 22 380Z', fill: '#FFFFFF' }],
    ['path', { d: 'M100 386 140 426 214 352', fill: 'none', stroke: '#1D4ED8', 'stroke-width': '38',
               'stroke-linecap': 'round', 'stroke-linejoin': 'round' }],
    ['circle', { cx: '478', cy: '437', r: '26', fill: '#FFFFFF' }],
  ].forEach(([tag, attrs]) => {
    const node = document.createElementNS(SVG_NS, tag);
    Object.entries(attrs).forEach(([name, value]) => node.setAttribute(name, value));
    svg.appendChild(node);
  });
  return svg;
}

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

const TECHNIQUE_CLASS = {
  urgency: 'pg-hl-urgency',
  authority: 'pg-hl-authority',
  fear: 'pg-hl-fear',
  scarcity: 'pg-hl-scarcity',
};

const TECHNIQUE_LABEL = {
  urgency: 'Urgency',
  authority: 'False authority',
  fear: 'Fear',
  scarcity: 'Scarcity',
};

function firstMatch(root, candidates) {
  for (const selector of candidates) {
    const el = root.querySelector(selector);
    if (el) return el;
  }
  return null;
}

/**
 * Every element matching the first candidate that matches anything. Only one
 * candidate is used, because they overlap: div.a3s.aiL is also a div.a3s, and
 * mixing them would attach twice to the same message.
 */
function allMatches(root, candidates) {
  for (const selector of candidates) {
    const found = root.querySelectorAll(selector);
    if (found.length) return [...found];
  }
  return [];
}

function closestMatch(el, candidates) {
  for (const selector of candidates) {
    const found = el.closest(selector);
    if (found) return found;
  }
  return null;
}

function escapeRegex(text) {
  return text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

/**
 * Pull the text the detector needs: subject line plus body, the same shape a
 * user would paste into the website.
 */
function extractEmail(bodyEl) {
  const subjectEl = firstMatch(document, SELECTORS.subject);
  const subject = subjectEl ? subjectEl.innerText.trim() : '';
  const body = bodyEl.innerText.trim();
  return subject ? `${subject}\n\n${body}` : body;
}

/**
 * The sender's address, from the header of the message this body belongs to,
 * so the API can compare it with where the links go. Empty if Gmail's markup
 * has moved - the scan still runs, just without that check.
 */
function extractSender(bodyEl) {
  const container = closestMatch(bodyEl, SELECTORS.message);
  const senderEl = container && firstMatch(container, SELECTORS.sender);
  return senderEl ? (senderEl.getAttribute('email') || '').trim() : '';
}

/* ------------------------------------------------------------------ *
 * The original message (full check)
 *
 * The page Gmail shows has the words but not the attachments, the pictures'
 * QR codes or the sender checks in the headers. Gmail serves the original
 * message - the same file as "Download message" - from its own address, so
 * this script, which runs on mail.google.com, can ask for it with the
 * signed-in session. Nothing is fetched from anywhere else.
 *
 * None of this is a public API either. Each address below is tried in turn,
 * and whatever comes back must look like an email file; if none does, the
 * scan falls back to the text on the page.
 * ------------------------------------------------------------------ */

// Same limit as the server and the website's upload.
const MAX_EML_BYTES = 10 * 1024 * 1024;
const FETCH_TIMEOUT_MS = 10000;

// The first line of an email file is a header ("Received: ...", "From: ..."),
// and among the headers is at least one every email has.
const HEADER_LINE = /^[!-9;-~]+:/;
const KNOWN_HEADER = /^(?:received|from|date|subject|message-id|mime-version|return-path|delivered-to|dkim-signature|authentication-results)[ \t]*:/im;

function looksLikeEmail(text) {
  const head = text.slice(0, 65536).replace(/^﻿/, '');
  return HEADER_LINE.test(head) && KNOWN_HEADER.test(head);
}

/**
 * Gmail's ids for the message this body belongs to. Its container carries the
 * permanent id ("#msg-f:1784...") and, in most versions, the older hex id the
 * download address uses. Older layouts put the hex id in a class name
 * ("m18c2f...") instead.
 */
function messageIds(bodyEl) {
  let hex = '';
  let perm = '';
  for (let node = bodyEl; node && node !== document.body; node = node.parentElement) {
    if (!hex) {
      const legacy = node.getAttribute('data-legacy-message-id') || '';
      const cls = [...node.classList].find((c) => /^m[0-9a-f]{15,16}$/.test(c));
      if (/^[0-9a-f]{10,20}$/i.test(legacy)) hex = legacy.toLowerCase();
      else if (cls) hex = cls.slice(1);
    }
    if (!perm) {
      const id = (node.getAttribute('data-message-id') || '').replace(/^#/, '');
      if (/^msg-[af]:\d{6,24}$/.test(id)) perm = id;
    }
    if (hex && perm) break;
  }
  // A "msg-f:" id is the hex id written in decimal.
  if (!hex && perm.startsWith('msg-f:')) {
    try { hex = BigInt(perm.slice(6)).toString(16); } catch (err) { /* stays empty */ }
  }
  return { hex, perm };
}

/** Gmail's per-account key, from a link or picture on the page that carries it. */
function accountKey() {
  for (const node of document.querySelectorAll('a[href*="ik="], img[src*="ik="]')) {
    const match = (node.getAttribute('href') || node.getAttribute('src') || '').match(/[?&]ik=([0-9a-f]{6,16})(?:&|$)/i);
    if (match) return match[1];
  }
  return '';
}

/** Where Gmail serves the original message, most direct first. */
function originalUrls(ids) {
  // "/mail/u/1/" for the second signed-in account, and so on.
  const base = `${location.origin}${location.pathname.replace(/\/*$/, '/')}`;
  const urls = [];
  if (ids.hex) urls.push(`${base}?view=att&th=${ids.hex}&attid=0&disp=comp&safe=1&zw`);
  if (ids.perm) {
    const ik = accountKey();
    if (ik) urls.push(`${base}?ik=${ik}&view=om&permmsgid=${ids.perm}`);
    urls.push(`${base}?view=om&permmsgid=${ids.perm}`);
  }
  return urls;
}

function decodeEntities(text) {
  const named = { lt: '<', gt: '>', amp: '&', quot: '"', apos: "'", nbsp: ' ' };
  return text.replace(/&(#x[0-9a-f]+|#\d+|[a-z]+);/gi, (whole, code) => {
    if (code[0] === '#') {
      const point = code[1].toLowerCase() === 'x' ? parseInt(code.slice(2), 16) : parseInt(code.slice(1), 10);
      return Number.isFinite(point) && point <= 0x10ffff ? String.fromCodePoint(point) : whole;
    }
    return named[code.toLowerCase()] ?? whole;
  });
}

/**
 * The message from Gmail's "Show original" page, where it sits in a <pre>.
 * Read with a pattern rather than parsed as HTML: Gmail's page only accepts
 * vetted HTML, and nothing here is ever put on the page.
 */
function fromShowOriginal(html) {
  const match = html.match(/<pre\b[^>]*\braw_message_text\b[^>]*>([\s\S]*?)<\/pre>/i);
  return match ? decodeEntities(match[1].replace(/<[^>]*>/g, '')) : '';
}

function toDataUrl(bytes) {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(reader.result);
    reader.onerror = () => reject(reader.error);
    reader.readAsDataURL(new Blob([bytes], { type: 'message/rfc822' }));
  });
}

/**
 * The original message as a data: URL, ready to hand to the background
 * worker, or the reason there is none: { dataUrl } or { reason }.
 */
async function fetchOriginal(bodyEl) {
  const urls = originalUrls(messageIds(bodyEl));
  if (!urls.length) return { reason: 'unavailable' };

  for (const url of urls) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), FETCH_TIMEOUT_MS);
    try {
      const response = await fetch(url, { credentials: 'include', signal: controller.signal });
      if (!response.ok) continue;
      // "Show original" is a web page around the message, so allow it room.
      if (Number(response.headers.get('content-length')) > MAX_EML_BYTES * 3) return { reason: 'too_large' };

      let bytes = new Uint8Array(await response.arrayBuffer());
      if (!looksLikeEmail(new TextDecoder('latin1').decode(bytes.subarray(0, 65536)))) {
        const text = fromShowOriginal(new TextDecoder('utf-8').decode(bytes));
        if (!looksLikeEmail(text)) continue;
        bytes = new TextEncoder().encode(text);
      }
      if (bytes.length > MAX_EML_BYTES) return { reason: 'too_large' };

      return { dataUrl: await toDataUrl(bytes) };
    } catch (err) {
      // Refused, sent somewhere else or timed out: try the next address.
    } finally {
      clearTimeout(timer);
    }
  }
  return { reason: 'unavailable' };
}

/** chrome.runtime.sendMessage as a promise. Throws if the extension was reloaded. */
function ask(message) {
  return new Promise((resolve) => {
    chrome.runtime.sendMessage(message, (reply) => {
      if (chrome.runtime.lastError) {
        resolve({ ok: false, message: 'The extension background worker did not reply.' });
        return;
      }
      resolve(reply);
    });
  });
}

/**
 * Scan one message: the whole file when the full check is on and Gmail
 * hands it over, otherwise the text on the page.
 *
 * `coverage` says which, for the line under the verdict: full, off,
 * unavailable, too_large or refused. `virusTotal` asks for its links (and
 * attachments' fingerprints) to be checked with VirusTotal.
 */
async function runScan(bodyEl, fullCheck, virusTotal) {
  const textRequest = { type: 'analyze', emailText: extractEmail(bodyEl), sender: extractSender(bodyEl), checkUrls: virusTotal };
  if (!fullCheck) return { data: await ask(textRequest), coverage: 'off' };

  const original = await fetchOriginal(bodyEl);
  let coverage = original.reason || 'unavailable';

  if (original.dataUrl) {
    const data = await ask({ type: 'analyze-eml', eml: original.dataUrl, checkUrls: virusTotal });
    if (data && data.ok) return { data, coverage: 'full' };
    // A missing token, the rate limit or a server that is down would stop
    // the text scan too, so say so instead of trying again without the file.
    const fileRefused = data && (data.status === 413 || data.status === 422 || data.error === 'bad_response');
    if (!fileRefused) return { data, coverage: 'full' };
    coverage = 'refused';
  }

  return { data: await ask(textRequest), coverage };
}

/* ------------------------------------------------------------------ *
 * Highlighting
 * ------------------------------------------------------------------ */

function clearHighlights(root) {
  root.querySelectorAll('mark.pg-hl').forEach((mark) => {
    const parent = mark.parentNode;
    if (!parent) return;
    parent.replaceChild(document.createTextNode(mark.textContent), mark);
    parent.normalize();
  });
}

/**
 * Wrap every whole-word occurrence of `regex` in the message body.
 *
 * Only text nodes are touched, and the replacement keeps the surrounding text
 * intact, so Gmail's own structure and event handlers are left alone. Nodes
 * already inside a highlight, or inside our own banner, are skipped so a second
 * scan cannot nest marks inside marks.
 */
function markMatches(root, regex, cssClass, label) {
  const walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT, {
    acceptNode(node) {
      if (!node.nodeValue || !node.nodeValue.trim()) return NodeFilter.FILTER_REJECT;
      const parent = node.parentElement;
      if (!parent) return NodeFilter.FILTER_REJECT;
      if (parent.closest('mark.pg-hl, .pg-banner, .pg-button, script, style')) {
        return NodeFilter.FILTER_REJECT;
      }
      return NodeFilter.FILTER_ACCEPT;
    },
  });

  const targets = [];
  let node;
  while ((node = walker.nextNode())) targets.push(node);

  let count = 0;

  for (const textNode of targets) {
    const text = textNode.nodeValue;
    regex.lastIndex = 0;
    if (!regex.test(text)) continue;

    regex.lastIndex = 0;
    const fragment = document.createDocumentFragment();
    let last = 0;
    let match;

    while ((match = regex.exec(text)) !== null) {
      if (match[0].length === 0) { regex.lastIndex += 1; continue; }

      if (match.index > last) {
        fragment.appendChild(document.createTextNode(text.slice(last, match.index)));
      }

      const mark = document.createElement('mark');
      mark.className = `pg-hl ${cssClass}`;
      mark.title = `${label} — flagged by PanshengGuard`;
      mark.textContent = match[0];
      fragment.appendChild(mark);

      last = match.index + match[0].length;
      count += 1;
    }

    if (last < text.length) {
      fragment.appendChild(document.createTextNode(text.slice(last)));
    }

    textNode.parentNode.replaceChild(fragment, textNode);
  }

  return count;
}

/**
 * Mark up the words that produced the verdict.
 *
 * The rule matches the scoring service exactly: a keyword has to start a word,
 * but may run on at the end. So "expire" marks the whole of "expires", while
 * "bank" does not match inside "Maybank" and "now" does not match inside
 * "know".
 *
 * Keeping the two in step matters - when they disagreed, the banner would name
 * a technique with nothing highlighted underneath it, which reads as a broken
 * feature rather than a correct refusal.
 */
function highlightTechniques(root, techniques) {
  clearHighlights(root);
  if (!techniques || typeof techniques !== 'object') return { count: 0, used: [] };

  let count = 0;
  const used = [];

  for (const [technique, terms] of Object.entries(techniques)) {
    const cssClass = TECHNIQUE_CLASS[technique];
    if (!cssClass || !Array.isArray(terms) || terms.length === 0) continue;

    // Longest first, so "24 hours" wins over "hours" and the phrase is marked
    // as one unit rather than being broken in half.
    const pattern = [...terms]
      .sort((a, b) => b.length - a.length)
      .map(escapeRegex)
      .join('|');

    if (!pattern) continue;

    // \w* on the end so the whole inflected word is highlighted - "expires"
    // is marked in full rather than leaving a stray "s" outside the box.
    const regex = new RegExp(`\\b(?:${pattern})\\w*`, 'gi');
    const marked = markMatches(root, regex, cssClass, TECHNIQUE_LABEL[technique] || technique);

    if (marked > 0) {
      count += marked;
      used.push(technique);
    }
  }

  return { count, used };
}

/* ------------------------------------------------------------------ *
 * Banner
 * ------------------------------------------------------------------ */

function stopTimers(banner) {
  (banner._pgTimers || []).forEach(clearTimeout);
  banner._pgTimers = [];
}

function bannerTop(statusText) {
  const top = el('div', 'pg-top');
  const brand = el('span', 'pg-brand');
  const mark = el('span', 'pg-mark');
  mark.appendChild(brandMark());
  brand.appendChild(mark);
  brand.appendChild(el('span', 'pg-brand-name', 'PanshengGuard'));
  top.appendChild(brand);
  top.appendChild(el('span', 'pg-status', statusText));
  return top;
}

/**
 * Loading state, shown while the real request is in flight. The steps only
 * advance visually; the last one stays open until the answer arrives.
 */
const TEXT_STEPS = ['Email content', 'Suspicious phrases', 'Threat intelligence'];
const FULL_STEPS = ['Original email from Gmail', 'Attachments and sender checks', 'Suspicious phrases', 'Threat intelligence'];
const STEP_AT_MS = [600, 1400, 2400];

function renderLoading(banner, labels = TEXT_STEPS) {
  stopTimers(banner);
  banner.className = 'pg-banner pg-loading';
  banner.textContent = '';

  banner.appendChild(bannerTop('Analyzing'));
  banner.appendChild(el('div', 'pg-loading-title', 'Analyzing this email…'));

  const bar = el('div', 'pg-scanbar');
  bar.appendChild(el('span', 'pg-scanbar-line'));
  banner.appendChild(bar);

  const list = el('ul', 'pg-steps');
  const steps = labels.map((label) => {
    const item = el('li', 'pg-step');
    item.appendChild(el('span', 'pg-step-dot'));
    item.appendChild(el('span', 'pg-step-label', label));
    list.appendChild(item);
    return item;
  });
  banner.appendChild(list);

  const set = (item, state) => { item.className = `pg-step ${state ? `is-${state}` : ''}`; };
  set(steps[0], 'active');
  banner._pgTimers = steps.slice(1).map((step, i) => setTimeout(() => {
    set(steps[i], 'done');
    set(step, 'active');
  }, STEP_AT_MS[i] ?? STEP_AT_MS[STEP_AT_MS.length - 1] + 1000 * (i - STEP_AT_MS.length + 1)));
}

function renderError(banner, message) {
  stopTimers(banner);
  banner.className = 'pg-banner pg-error';
  banner.textContent = '';

  banner.appendChild(bannerTop('Not checked'));

  const title = el('div', 'pg-error-title', 'Could not check this email');
  banner.appendChild(title);

  banner.appendChild(el('div', 'pg-message', message));

  const actions = el('div', 'pg-actions');
  const retry = el('button', 'pg-btn pg-btn-primary', 'Try again');
  retry.type = 'button';
  retry.addEventListener('click', () => { if (banner._pgScanButton) banner._pgScanButton.click(); });
  actions.appendChild(retry);
  banner.appendChild(actions);
}

/**
 * One CVSS-style score block: kicker, "7.6 / 10", severity and a 10-segment
 * bar that fills continuously (6.1 = six segments and a tenth).
 */
function scoreBlock(label, sub) {
  const block = el('div', 'pg-metric');
  block.appendChild(el('div', 'pg-kicker', label));
  const line = el('div', 'pg-score');
  const value = el('span', 'pg-score-value', '0.0');
  line.appendChild(value);
  line.appendChild(el('span', 'pg-score-max', '/ 10'));
  block.appendChild(line);
  const sev = el('div', 'pg-band', '');
  block.appendChild(sev);
  const meter = el('div', 'pg-meter');
  const cells = [];
  for (let i = 0; i < 10; i += 1) {
    const cell = el('span');
    meter.appendChild(cell);
    cells.push(cell);
  }
  block.appendChild(meter);
  block.appendChild(el('div', 'pg-raw', sub));
  return { block, value, sev, cells };
}

/** Count both scores up from 0.0 so they read as generated, not printed. */
function animateScores(banner, metrics) {
  const reduce = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  const paint = (t) => {
    metrics.forEach((m) => {
      const v = Math.round(m.target * t * 10) / 10;
      m.value.textContent = v.toFixed(1);
      m.cells.forEach((cell, i) => cell.style.setProperty('--f', Math.max(0, Math.min(1, v - i)).toFixed(2)));
      const sev = severityFor(v);
      m.sev.textContent = sev.name;
      BAND_CLASSES.forEach((c) => m.block.classList.remove(c));
      m.block.classList.add(sev.cls);
    });
  };
  if (reduce) { paint(1); return; }

  const start = performance.now();
  const step = () => {
    const p = Math.min(1, (performance.now() - start) / 900);
    paint(1 - Math.pow(1 - p, 3));
    if (p < 1) banner._pgTimers.push(setTimeout(step, 16));
  };
  paint(0);
  banner._pgTimers.push(setTimeout(step, 120));
}

const COVERAGE = {
  full: 'Checked the whole email: text, links, attachments, pictures and sender checks.',
  off: 'Checked the text only. The full check is turned off in the extension’s settings.',
  unavailable: 'Checked the text only: Gmail did not hand over the original email.',
  too_large: 'Checked the text only: this email is over 10 MB, too large for a full check.',
  refused: 'Checked the text only: the server could not read the original email.',
};

const plural = (n, word) => `${n} ${word}${n === 1 ? '' : 's'}`;

// What VirusTotal said about one attachment's fingerprint.
const VT_FILE = {
  malicious: 'VirusTotal: flagged as malicious.',
  suspicious: 'VirusTotal: flagged as suspicious.',
  clean: 'VirusTotal: no engine flags it.',
  unknown: 'Never seen by VirusTotal.',
  error: 'VirusTotal could not check it.',
};

/**
 * One line on what VirusTotal checked. Its free tier answers four requests
 * a minute, so "could not check" is expected now and then and says why.
 */
function virusTotalLine(vt) {
  const total = (vt.links || 0) + (vt.files || 0);
  if (!total) return { cls: 'none', text: 'VirusTotal: no links or attachments to check.' };
  if ((vt.unchecked || 0) >= total) {
    return { cls: 'busy', text: 'VirusTotal could not answer right now: its free limit is 4 checks a minute. Scan again in a minute.' };
  }
  const what = [vt.links ? plural(vt.links, 'link') : '', vt.files ? plural(vt.files, 'attachment') : ''].filter(Boolean).join(' and ');
  let text = `VirusTotal checked ${what}: ${vt.flagged ? `${vt.flagged} flagged.` : 'none flagged.'}`;
  if (vt.unchecked) text += ` ${vt.unchecked} could not be checked (limit of 4 a minute).`;
  return { cls: vt.flagged ? 'bad' : 'ok', text };
}

/**
 * Serious warning signs from the whole file or the links, above everything
 * else - as on the website report - because the text model reads words only
 * and a harmless-sounding email can still carry a disguised program or a
 * lookalike link.
 */
function warningsAlert(warnings, isPhishing) {
  const alert = el('div', `pg-alert${isPhishing ? '' : ' pg-alert-override'}`);
  alert.setAttribute('role', 'alert');
  alert.appendChild(el('strong', 'pg-alert-title', isPhishing
    ? `${plural(warnings.length, 'serious warning sign')} back this up.`
    : `The words look harmless, but PanshengGuard found ${plural(warnings.length, 'serious warning sign')}. Treat this email as dangerous.`));
  const list = el('ul', 'pg-alert-list');
  warnings.slice(0, 4).forEach((warning) => list.appendChild(el('li', '', warning)));
  alert.appendChild(list);
  return alert;
}

/** What only the whole file shows: sender checks, attachments, pictures. */
function emailFileBlock(file, warnings, compact) {
  const attachments = Array.isArray(file.attachments) ? file.attachments : [];
  const auth = file.auth || {};
  const passed = ['spf', 'dkim', 'dmarc'].filter((key) => auth[key] === 'pass').length;

  const wrap = compact ? document.createElement('details') : el('div');
  wrap.className = 'pg-file';
  wrap.appendChild(compact
    ? el('summary', '', `Email file: ${plural(attachments.length, 'attachment')} · sender checks ${passed}/3 passed`)
    : el('div', 'pg-kicker', 'Email file'));

  const checks = el('div', 'pg-auth');
  [['spf', 'SPF'], ['dkim', 'DKIM'], ['dmarc', 'DMARC']].forEach(([key, label]) => {
    const value = typeof auth[key] === 'string' ? auth[key] : '';
    const state = value === 'pass' ? 'pass' : (/fail|error/.test(value) ? 'fail' : 'unknown');
    checks.appendChild(el('span', `pg-auth-chip pg-auth-${state}`, `${label} ${value || 'not found'}`));
  });
  if (file.from_domain) checks.appendChild(el('span', 'pg-auth-from', `from ${file.from_domain}`));
  wrap.appendChild(checks);

  if (attachments.length) {
    const list = el('ul', 'pg-attachments');
    attachments.forEach((attachment) => {
      const notes = Array.isArray(attachment.warnings) ? attachment.warnings : [];
      const item = el('li', notes.length ? 'pg-att pg-att-bad' : 'pg-att');
      item.appendChild(el('span', 'pg-att-name', attachment.name || 'unnamed'));
      item.appendChild(el('span', 'pg-att-note', notes.length ? notes.join(' ') : 'No warning signs found.'));
      if (VT_FILE[attachment.virustotal]) {
        item.appendChild(el('span', `pg-att-vt pg-att-vt-${attachment.virustotal}`, VT_FILE[attachment.virustotal]));
      }
      list.appendChild(item);
    });
    wrap.appendChild(list);
  } else {
    wrap.appendChild(el('div', 'pg-file-line', 'No attachments.'));
  }

  const pictures = [];
  if (file.pictures) pictures.push(plural(file.pictures, 'picture'));
  if (file.qr_codes) pictures.push(`${plural(file.qr_codes, 'QR code')} read`);
  if (pictures.length) wrap.appendChild(el('div', 'pg-file-line', pictures.join(' · ')));

  // Findings not already in the alert above.
  const findings = (Array.isArray(file.findings) ? file.findings : [])
    .filter((finding) => !warnings.includes(finding.text));
  if (findings.length) {
    const list = el('ul', 'pg-signals pg-file-findings');
    findings.forEach((finding) => list.appendChild(el('li', '', finding.text)));
    wrap.appendChild(list);
  }

  return wrap;
}

function renderResult(banner, bodyEl, data, coverage = 'off') {
  stopTimers(banner);

  if (!data || !data.ok) {
    clearHighlights(bodyEl);
    renderError(banner, (data && data.message) || 'The extension background worker did not reply.');
    return;
  }

  const probScore = cvssFromPercent(data.probability);          // API sends a percentage
  const sophScore = cvssFromPercent(data.sophistication_score); // 0-100
  const band = severityFor(probScore);
  const warnings = Array.isArray(data.warnings) ? data.warnings : [];
  // A quiet card would hide a serious warning, so it opens up when there is one.
  const compact = band.compact && warnings.length === 0;
  const { count, used } = highlightTechniques(bodyEl, data.techniques);

  // Light the highlighted phrases one after another, top to bottom.
  bodyEl.querySelectorAll('mark.pg-hl').forEach((mark, i) => {
    mark.style.animationDelay = `${Math.min(i, 12) * 90}ms`;
    mark.classList.add('pg-hl-reveal');
  });

  banner.className = `pg-banner ${band.cls}${compact ? ' pg-compact' : ''}${warnings.length ? ' pg-has-warnings' : ''}`;
  banner.textContent = '';

  banner.appendChild(bannerTop('Threat assessment'));
  if (warnings.length) banner.appendChild(warningsAlert(warnings, data.label === 'PHISHING'));

  // --- score + detected ---
  const main = el('div', 'pg-main');

  const scores = el('div', 'pg-scores');
  const prob = scoreBlock('Phishing probability', 'How likely it is phishing');
  const soph = scoreBlock('Sophistication', 'How convincing the tactics are');
  scores.appendChild(prob.block);
  scores.appendChild(soph.block);
  main.appendChild(scores);

  const detectCol = el('div', 'pg-detect-col');
  detectCol.appendChild(el('div', 'pg-kicker', 'Detected'));
  const chips = el('div', 'pg-chips');
  const techniquesFound = used.length
    ? used
    : Object.keys(data.techniques || {}).filter((t) => TECHNIQUE_CLASS[t]);
  if (techniquesFound.length) {
    techniquesFound.forEach((technique, i) => {
      const chip = el('span', `pg-chip ${TECHNIQUE_CLASS[technique]}`, TECHNIQUE_LABEL[technique] || technique);
      chip.style.animationDelay = `${300 + i * 140}ms`;
      chips.appendChild(chip);
    });
  } else {
    chips.appendChild(el('span', 'pg-chip pg-chip-none', 'No manipulation techniques'));
  }
  detectCol.appendChild(chips);

  const meta = el('div', 'pg-meta');
  meta.textContent = count > 0
    ? `${count} phrase${count === 1 ? '' : 's'} highlighted in the message · Model: ${data.label === 'PHISHING' ? 'Phishing' : 'Legitimate'}`
    : `Model: ${data.label === 'PHISHING' ? 'Phishing' : 'Legitimate'}`;
  detectCol.appendChild(meta);
  main.appendChild(detectCol);

  banner.appendChild(main);

  // --- structural signals ---
  const signals = Array.isArray(data.signals) ? data.signals : [];
  if (signals.length) {
    // Quiet bands hide the reasoning behind a summary line; the loud bands
    // show it outright, because that is when the reader needs it.
    const host = compact ? document.createElement('details') : el('div', 'pg-signals-wrap');
    if (compact) {
      host.appendChild(el('summary', '', `${signals.length} thing${signals.length === 1 ? '' : 's'} worth knowing`));
    } else {
      host.appendChild(el('div', 'pg-kicker', 'Why'));
    }
    const list = el('ul', 'pg-signals');
    signals.forEach((signal) => list.appendChild(el('li', '', signal)));
    host.appendChild(list);
    banner.appendChild(host);
  } else {
    banner.appendChild(el('p', 'pg-none', 'No structural red flags fired on this message.'));
  }

  // --- the whole file ---
  if (data.email_file) banner.appendChild(emailFileBlock(data.email_file, warnings, compact));
  if (data.virustotal) {
    const vt = virusTotalLine(data.virustotal);
    banner.appendChild(el('div', `pg-vt pg-vt-${vt.cls}`, vt.text));
  }
  banner.appendChild(el('div', `pg-coverage pg-coverage-${coverage === 'full' ? 'full' : 'text'}`, COVERAGE[coverage] || COVERAGE.off));

  // --- actions ---
  const actions = el('div', 'pg-actions');
  if (data.detail_url) {
    const link = el('a', 'pg-btn pg-btn-primary', 'View full report');
    link.href = data.detail_url;
    link.target = '_blank';
    link.rel = 'noopener noreferrer';
    actions.appendChild(link);
  }
  const again = el('button', 'pg-btn', 'Scan again');
  again.type = 'button';
  again.addEventListener('click', () => { if (banner._pgScanButton) banner._pgScanButton.click(); });
  actions.appendChild(again);
  banner.appendChild(actions);

  animateScores(banner, [
    { ...prob, target: probScore },
    { ...soph, target: sophScore },
  ]);
}

/* ------------------------------------------------------------------ *
 * Wiring
 * ------------------------------------------------------------------ */

/** False once the extension has been reloaded under this open tab. */
function extensionAlive() {
  try {
    return Boolean(chrome.runtime && chrome.runtime.id);
  } catch (err) {
    return false;
  }
}

function showReloadNotice(banner, button) {
  stopTimers(banner);
  button.disabled = false;
  button.textContent = 'Scan with PanshengGuard';
  renderError(banner, 'PanshengGuard was updated or reloaded. Refresh this Gmail tab (F5), then scan again.');
}

function attach(bodyEl) {
  if (bodyEl.dataset.pgAttached === '1') return;
  bodyEl.dataset.pgAttached = '1';

  const container = closestMatch(bodyEl, SELECTORS.message) || bodyEl.parentElement;
  if (!container) return;

  const banner = document.createElement('div');
  banner.className = 'pg-banner pg-idle';
  banner.textContent = 'Not checked yet. Scan this email to see its threat score.';

  const button = document.createElement('button');
  button.type = 'button';
  button.className = 'pg-button';
  button.textContent = 'Scan with PanshengGuard';
  banner._pgScanButton = button; // lets "Scan again" / "Try again" reuse this button

  // Manual rather than automatic on purpose: scanning every message as it
  // opens would send the contents of the whole mailbox to the server, and
  // would burn the per-user rate limit within seconds of scrolling.
  button.addEventListener('click', async () => {
    // After the extension is reloaded or updated in chrome://extensions, the
    // copy of this script already running in an open Gmail tab is cut off
    // from it ("Extension context invalidated"). Say so plainly instead of
    // throwing; refreshing the tab loads the new version.
    if (!extensionAlive()) {
      showReloadNotice(banner, button);
      return;
    }

    button.disabled = true;
    button.textContent = 'Scanning…';
    clearHighlights(bodyEl);

    try {
      const { fullCheck, virusTotal } = await chrome.storage.local.get({ fullCheck: true, virusTotal: true });
      renderLoading(banner, (fullCheck ? FULL_STEPS : TEXT_STEPS)
        .map((step) => (virusTotal && step === 'Threat intelligence' ? 'VirusTotal and threat intelligence' : step)));
      const { data, coverage } = await runScan(bodyEl, fullCheck, virusTotal);
      button.disabled = false;
      button.textContent = 'Scan again';
      renderResult(banner, bodyEl, data, coverage);
    } catch (err) {
      if (!extensionAlive()) {
        showReloadNotice(banner, button);
        return;
      }
      button.disabled = false;
      button.textContent = 'Scan with PanshengGuard';
      renderError(banner, `Something went wrong while scanning: ${err && err.message ? err.message : err}`);
    }
  });

  // Insert directly above the message body. Gmail's message container is a
  // multi-column flex row (avatar | content); prepending to it squeezed the
  // banner into a sliver beside the avatar. The body's own parent is the
  // content column, so the banner gets the full reading width.
  const host = bodyEl.parentElement || container;
  if (host === container) {
    container.prepend(banner);
    container.prepend(button);
  } else {
    host.insertBefore(button, bodyEl);
    host.insertBefore(banner, bodyEl);
  }
}

/**
 * Gmail swaps message bodies in and out without a navigation event, so watch
 * the DOM rather than running once at load.
 *
 * Every body, not just the first: a conversation renders each expanded message
 * separately, and attaching only to the first one left the newest reply -
 * often the one worth checking - without a scan button.
 */
const observer = new MutationObserver(() => {
  allMatches(document, SELECTORS.body).forEach(attach);
});

observer.observe(document.body, { childList: true, subtree: true });

// In case a message is already open when the script loads.
allMatches(document, SELECTORS.body).forEach(attach);
