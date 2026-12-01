/*
 * "Check your copy" on the evidence verification page.
 *
 * Hashes the pasted email in the browser with SHA-256 and compares it with
 * the evidence hash in the report. Nothing is sent to the server.
 *
 * canonical() must match EvidenceLedger::canonicalEvidence() in PHP exactly:
 * line endings to LF, then leading and trailing whitespace removed.
 */
(function () {
    'use strict';

    var form = document.querySelector('[data-evidence-check]');
    if (!form) return;

    var input = form.querySelector('textarea');
    // Evidence from an uploaded .eml file is checked against the file itself,
    // byte for byte, with no canonical form.
    var fileInput = form.querySelector('input[type="file"]');
    var out = form.querySelector('[data-evidence-result]');
    var expected = (form.getAttribute('data-expected') || '').toLowerCase();

    function canonical(text) {
        return text
            .replace(/\r\n?/g, '\n')
            .replace(/^[\s﻿​‎]+|[\s﻿​‎]+$/g, '');
    }

    function toHex(buffer) {
        var bytes = new Uint8Array(buffer);
        var hex = '';
        for (var i = 0; i < bytes.length; i++) {
            hex += (bytes[i] < 16 ? '0' : '') + bytes[i].toString(16);
        }
        return hex;
    }

    function show(ok, title, hash) {
        out.className = 'ev-check-result ' + (ok ? 'ev-ok' : 'ev-bad');
        out.textContent = title;
        if (hash) {
            var line = document.createElement('span');
            line.className = 'ev-hash';
            line.textContent = 'Your copy: ' + hash;
            out.appendChild(line);
        }
    }

    form.addEventListener('submit', function (event) {
        event.preventDefault();

        if (fileInput) {
            var file = fileInput.files && fileInput.files[0];
            if (!file) {
                show(false, 'Choose the original .eml file first.');
                return;
            }
            if (!window.crypto || !window.crypto.subtle || !file.arrayBuffer) {
                show(false, 'This browser cannot compute SHA-256 here. Open the page over HTTPS.');
                return;
            }
            file.arrayBuffer().then(function (buffer) {
                return window.crypto.subtle.digest('SHA-256', buffer);
            }).then(function (buffer) {
                var hash = toHex(buffer);
                if (hash === expected) {
                    show(true, '✔ Match: this is the same email file that was analysed.', hash);
                } else {
                    show(false, '✘ No match: this file differs from the analysed one (even one byte changes the hash).', hash);
                }
            });
            return;
        }

        if (!input.value.trim()) {
            show(false, 'Paste the original email first.');
            return;
        }
        if (!window.crypto || !window.crypto.subtle || !window.TextEncoder) {
            show(false, 'This browser cannot compute SHA-256 here. Open the page over HTTPS.');
            return;
        }

        var bytes = new TextEncoder().encode(canonical(input.value));
        window.crypto.subtle.digest('SHA-256', bytes).then(function (buffer) {
            var hash = toHex(buffer);
            if (hash === expected) {
                show(true, '✔ Match: this is the same email that was analysed.', hash);
            } else {
                show(false, '✘ No match: this text differs from the analysed email (even one character changes the hash).', hash);
            }
        });
    });
})();
