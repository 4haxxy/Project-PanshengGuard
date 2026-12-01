/**
 * Service worker: the only place that talks to the API.
 *
 * The content script runs inside mail.google.com, so a fetch from there would
 * be a cross-origin request from Google's origin and would be blocked. Requests
 * made here carry the extension's own origin, and because the API host is
 * listed in host_permissions, Chrome allows them without a CORS preflight.
 *
 * Keeping the token here also means it is never exposed to page scripts.
 */

// The public site, so a copy downloaded from it works after pasting a token.
// Running the site locally? Change the server address in the popup.
const DEFAULTS = {
  apiBase: 'https://pansheng.my',
  token: '',
};

async function settings() {
  const stored = await chrome.storage.local.get(DEFAULTS);
  return { ...DEFAULTS, ...stored };
}

/**
 * One call to the Laravel API. Never throws - the caller gets a plain object
 * either way, so a dead server shows a readable message in the banner rather
 * than a silent failure.
 */
async function callApi(path, options = {}) {
  const { apiBase, token } = await settings();

  if (!token) {
    return {
      ok: false,
      error: 'no_token',
      message: 'No API token set. Open the extension popup and paste the token from your profile page.',
    };
  }

  let response;
  try {
    response = await fetch(`${apiBase.replace(/\/+$/, '')}/api/extension${path}`, {
      ...options,
      headers: {
        'Authorization': `Bearer ${token}`,
        'Accept': 'application/json',
        // A file goes as multipart form data, whose boundary fetch sets itself.
        ...(typeof options.body === 'string' ? { 'Content-Type': 'application/json' } : {}),
        ...(options.headers || {}),
      },
    });
  } catch (err) {
    return {
      ok: false,
      error: 'unreachable',
      message: `Could not reach ${apiBase}. Is the Laravel server running?`,
    };
  }

  let data = null;
  try {
    data = await response.json();
  } catch (err) {
    return {
      ok: false,
      error: 'bad_response',
      message: `The server replied with ${response.status} but not JSON.`,
    };
  }

  if (!response.ok) {
    return {
      ok: false,
      error: data.error || 'request_failed',
      // Laravel sends `message` for both our own errors and validation ones.
      message: data.message || `Request failed with status ${response.status}.`,
      status: response.status,
    };
  }

  return data;
}

const EML_DATA_URL = 'data:message/rfc822;base64,';

/**
 * The original message, which the Gmail tab fetched from Gmail and passed
 * here as a data: URL, sent on as an .eml file - the same upload the website
 * takes. Only data: URLs are accepted, so this worker never fetches an
 * address it was handed.
 */
async function analyzeEml(dataUrl, checkUrls) {
  if (typeof dataUrl !== 'string' || !dataUrl.startsWith(EML_DATA_URL)) {
    return { ok: false, error: 'bad_file', status: 422, message: 'The email file could not be read.' };
  }

  let form;
  try {
    const blob = await (await fetch(dataUrl)).blob();
    form = new FormData();
    form.append('eml_file', new Blob([blob], { type: 'message/rfc822' }), 'message.eml');
    form.append('check_urls', checkUrls ? '1' : '0');
  } catch (err) {
    return { ok: false, error: 'bad_file', status: 422, message: 'The email file could not be read.' };
  }

  return callApi('/analyze-eml', { method: 'POST', body: form });
}

chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
  if (message?.type === 'ping') {
    callApi('/ping').then(sendResponse);
    return true; // keep the channel open for the async reply
  }

  if (message?.type === 'analyze') {
    callApi('/analyze', {
      method: 'POST',
      body: JSON.stringify({
        email_text: message.emailText,
        sender: typeof message.sender === 'string' ? message.sender : '',
        check_urls: message.checkUrls === true,
      }),
    }).then(sendResponse);
    return true;
  }

  if (message?.type === 'analyze-eml') {
    analyzeEml(message.eml, message.checkUrls === true).then(sendResponse);
    return true;
  }

  return false;
});
