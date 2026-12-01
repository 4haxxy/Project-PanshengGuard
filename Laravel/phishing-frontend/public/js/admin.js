/* Admin panel: confirmation on forms that change an account, and the
   overview chart. */
(function () {
    'use strict';

    // A form with data-confirm asks first. If it has a "reason" field, the
    // question is a prompt and the answer goes into the audit log. These forms
    // carry data-no-busy, because ui.js would otherwise grey out the button
    // even when the question is cancelled.
    document.querySelectorAll('form[data-confirm]').forEach(function (form) {
        form.addEventListener('submit', function (e) {
            var reason = form.querySelector('input[name="reason"]');

            if (reason) {
                var answer = window.prompt(form.dataset.confirm, '');
                if (answer === null) {
                    e.preventDefault();
                    return;
                }
                reason.value = answer.trim().slice(0, 200);
            } else if (!window.confirm(form.dataset.confirm)) {
                e.preventDefault();
            }
        });
    });

    var canvas = document.getElementById('adminTrend');
    if (!canvas || typeof Chart === 'undefined') return;

    var data = JSON.parse(canvas.dataset.chart || '{}');
    var chart = null;

    // Colours come from the theme tokens, so the chart follows light and dark.
    function draw() {
        var css = getComputedStyle(document.documentElement);
        var token = function (name, fallback) { return css.getPropertyValue(name).trim() || fallback; };

        var muted = token('--text-3', '#6B7689');
        var line = token('--line', '#E4E8EF');

        Chart.defaults.font.family = 'Inter, system-ui, sans-serif';
        Chart.defaults.font.size = 11;

        if (chart) chart.destroy();

        chart = new Chart(canvas.getContext('2d'), {
            type: 'bar',
            data: {
                labels: data.labels || [],
                datasets: [
                    { label: 'Phishing', data: data.phishing || [], backgroundColor: token('--risk-vhigh', '#DC2626'), borderRadius: 3, maxBarThickness: 14 },
                    { label: 'Legitimate', data: data.legitimate || [], backgroundColor: token('--accent', '#2563EB'), borderRadius: 3, maxBarThickness: 14 }
                ]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                animation: { duration: 700, easing: 'easeOutQuart' },
                interaction: { mode: 'index', intersect: false },
                plugins: {
                    legend: {
                        align: 'end',
                        labels: { color: muted, usePointStyle: true, pointStyle: 'rectRounded', boxWidth: 8, boxHeight: 8, padding: 16 }
                    },
                    tooltip: {
                        backgroundColor: token('--surface-raised', '#FFFFFF'),
                        borderColor: line,
                        borderWidth: 1,
                        titleColor: token('--text', '#0B1426'),
                        bodyColor: muted,
                        padding: 10,
                        cornerRadius: 8,
                        usePointStyle: true
                    }
                },
                scales: {
                    x: { stacked: true, ticks: { color: muted, maxRotation: 0, autoSkipPadding: 14 }, grid: { display: false }, border: { color: line } },
                    y: { stacked: true, beginAtZero: true, ticks: { color: muted, precision: 0, padding: 8 }, grid: { color: line }, border: { display: false } }
                }
            }
        });
    }

    draw();
    document.addEventListener('pg:themechange', draw);
})();


/* Administrator sign-out countdown.

   The server signs an administrator out after a spell without requests
   (EnforceAdminSession). This keeps the page honest about it:
     - while someone is using the page, a ping every 30 seconds at most keeps
       the session alive, so reading a long page is not "idle";
     - in the last minute a banner counts down, with a button to stay;
     - when time is up the page goes to the sign-in screen, so admin data is
       not left showing on an unattended screen.
   Another open admin tab may have kept the session alive meanwhile, so the
   page asks the server how long is really left before acting. */
(function () {
    'use strict';

    var meta = function (name) {
        var el = document.querySelector('meta[name="' + name + '"]');
        return el ? el.content : null;
    };

    var limit = parseInt(meta('admin-idle'), 10) * 1000;
    var sessionUrl = meta('admin-session');
    var loginUrl = meta('admin-login') || '/login';
    if (!limit || !sessionUrl) return;

    // The last minute, or the last half when the limit is short (a one-minute demo).
    var WARN = Math.min(60 * 1000, limit / 2);
    var PING_EVERY = 30 * 1000;
    var lastPing = Date.now(); // loading this page was a request
    var checking = false;
    var banner = null;

    function deadline() { return lastPing + limit; }

    function ask(peek) {
        var headers = { 'Accept': 'application/json', 'X-Requested-With': 'XMLHttpRequest' };
        if (peek) headers['X-Admin-Peek'] = '1';

        return fetch(sessionUrl, { headers: headers, credentials: 'same-origin', cache: 'no-store' })
            .then(function (response) {
                return response.json().catch(function () { return {}; }).then(function (data) {
                    if (response.status === 401) {
                        window.location.href = data.login || loginUrl;
                        throw new Error('signed out');
                    }
                    return data;
                });
            });
    }

    function stayAlive() {
        lastPing = Date.now();
        hideBanner();
        ask(false).catch(function () {});
    }

    function onActivity() {
        if (Date.now() - lastPing >= PING_EVERY) stayAlive();
    }

    ['pointerdown', 'keydown', 'scroll', 'touchstart', 'mousemove'].forEach(function (type) {
        window.addEventListener(type, onActivity, { passive: true });
    });

    function showBanner(seconds) {
        if (!banner) {
            banner = document.createElement('div');
            banner.className = 'idle-banner';
            banner.setAttribute('role', 'alertdialog');
            banner.setAttribute('aria-live', 'assertive');
            banner.innerHTML = '<span class="idle-text"></span><button type="button" class="btn btn-primary btn-sm">Stay signed in</button>';
            banner.querySelector('button').addEventListener('click', stayAlive);
            document.body.appendChild(banner);
        }
        var m = Math.floor(seconds / 60), s = seconds % 60;
        banner.querySelector('.idle-text').textContent =
            'For your security you will be signed out in ' + m + ':' + (s < 10 ? '0' : '') + s + '.';
    }

    function hideBanner() {
        if (banner) {
            banner.remove();
            banner = null;
        }
    }

    setInterval(function () {
        var left = deadline() - Date.now();

        if (left > WARN) {
            hideBanner();
            return;
        }
        if (left > 0) {
            showBanner(Math.ceil(left / 1000));
            return;
        }
        if (checking) return;

        // Time is up here. Ask without counting as activity: a 401 sends the
        // page to sign-in; time left means another tab kept the session going.
        checking = true;
        ask(true).then(function (data) {
            var remaining = (data.remaining || 0) * 1000;
            lastPing = Date.now() - (limit - remaining);
            checking = false;
        }).catch(function () {
            // Offline or the server is down: try again in ten seconds.
            lastPing = Date.now() - limit + 10 * 1000;
            checking = false;
        });
    }, 1000);
})();
