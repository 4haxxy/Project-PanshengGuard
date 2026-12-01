/*
 * "Warn your family": the share panel on a PanshengGuard report.
 *
 * The message sits in an editable box. WhatsApp opens wa.me with whatever is
 * in the box, the phone's own share menu is offered where the browser has
 * one, and Copy puts the text on the clipboard. Nothing is sent anywhere
 * until the user picks one of them.
 */
(function () {
    'use strict';

    var panel = document.querySelector('[data-share]');
    if (!panel) return;

    var box = panel.querySelector('[data-share-text]');
    var whatsapp = panel.querySelector('[data-share-whatsapp]');
    var native = panel.querySelector('[data-share-native]');
    var copy = panel.querySelector('[data-share-copy]');
    var status = panel.querySelector('[data-share-status]');
    var messages = { ms: panel.getAttribute('data-share-ms'), en: panel.getAttribute('data-share-en') };
    var edited = false;
    var statusTimer = null;

    function syncLink() {
        whatsapp.href = 'https://wa.me/?text=' + encodeURIComponent(box.value);
    }

    function say(text) {
        status.textContent = text;
        clearTimeout(statusTimer);
        statusTimer = setTimeout(function () { status.textContent = ''; }, 3000);
    }

    box.addEventListener('input', function () {
        edited = true;
        syncLink();
    });

    panel.querySelectorAll('[data-share-lang]').forEach(function (button) {
        button.addEventListener('click', function () {
            var lang = button.getAttribute('data-share-lang');
            if (button.getAttribute('aria-pressed') === 'true') return;
            if (edited && !window.confirm('Replace your changes with the ' + (lang === 'ms' ? 'Malay' : 'English') + ' message?')) return;

            box.value = messages[lang];
            edited = false;
            syncLink();
            panel.querySelectorAll('[data-share-lang]').forEach(function (other) {
                other.setAttribute('aria-pressed', other === button ? 'true' : 'false');
            });
        });
    });

    if (navigator.share) {
        native.hidden = false;
        native.addEventListener('click', function () {
            navigator.share({ text: box.value }).catch(function () { /* cancelled */ });
        });
    }

    copy.addEventListener('click', function () {
        if (navigator.clipboard && navigator.clipboard.writeText) {
            navigator.clipboard.writeText(box.value).then(function () {
                say('Copied. Paste it into any chat.');
            }, fallbackCopy);
        } else {
            fallbackCopy();
        }
    });

    // Older browsers, or a page opened over plain HTTP: select and copy.
    function fallbackCopy() {
        box.focus();
        box.select();
        try {
            say(document.execCommand('copy') ? 'Copied. Paste it into any chat.' : 'Select the text and copy it.');
        } catch (e) {
            say('Select the text and copy it.');
        }
    }

    syncLink();
})();
