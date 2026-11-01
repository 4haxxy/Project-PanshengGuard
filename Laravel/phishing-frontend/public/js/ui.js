/**
 * PanshengGuard — shared UI behaviour (no dependencies).
 *
 *  - theme toggle (light / dark, remembered per browser)
 *  - mobile navigation
 *  - animated logo (navbar figure stands up on scroll, footer catch)
 *  - reveal-on-scroll for marketing sections
 *  - busy state on form submit buttons
 *
 * Purely presentational: nothing here talks to the server.
 */
(function () {
    'use strict';

    var root = document.documentElement;

    /* ---- Theme ------------------------------------------------------- */
    document.querySelectorAll('[data-theme-toggle]').forEach(function (btn) {
        btn.addEventListener('click', function () {
            var next = root.getAttribute('data-theme') === 'dark' ? 'light' : 'dark';
            root.setAttribute('data-theme', next);
            try { localStorage.setItem('pg-theme', next); } catch (e) {}
            document.dispatchEvent(new CustomEvent('pg:themechange', { detail: next }));
        });
    });

    /* ---- Mobile navigation ------------------------------------------- */
    var nav = document.querySelector('.nav');
    var toggle = document.getElementById('navToggle');
    var links = document.getElementById('navLinks');
    if (toggle && links) {
        // .open on the nav as well, so the logo stands up out of the menu's way.
        toggle.addEventListener('click', function () {
            var open = links.classList.toggle('open');
            if (nav) nav.classList.toggle('open', open);
            toggle.setAttribute('aria-expanded', open ? 'true' : 'false');
        });
        document.addEventListener('keydown', function (e) {
            if (e.key === 'Escape' && links.classList.contains('open')) {
                links.classList.remove('open');
                if (nav) nav.classList.remove('open');
                toggle.setAttribute('aria-expanded', 'false');
            }
        });
    }

    /* ---- Animated logo ------------------------------------------------
       The motion itself is CSS (app.css, "Animated logo"); this only sets
       the state classes. With reduced motion the logo is shown finished. */
    if (nav) {
        var onScroll = function () { nav.classList.toggle('scrolled', window.scrollY > 16); };
        onScroll();
        window.addEventListener('scroll', onScroll, { passive: true });
    }

    var navMark = document.querySelector('.nav-mark');
    var footMark = document.querySelector('.foot-mark');
    var footLogo = document.querySelector('.foot-logo');
    var reduceMotion = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;

    if (reduceMotion) {
        document.querySelectorAll('.logo-anim').forEach(function (svg) { svg.classList.add('in'); });
    } else {
        if (navMark) {
            setTimeout(function () { navMark.classList.add('in'); }, 350);
            var brand = navMark.closest('.brand');
            brand.addEventListener('mouseenter', function () {
                navMark.classList.add('caught');
                setTimeout(function () { navMark.classList.remove('caught'); }, 800);
            });
        }

        var catchIt = function (svg) {
            if (svg.classList.contains('catch')) return;
            svg.classList.add('catch');
            setTimeout(function () { svg.classList.add('caught'); }, 1050);
            setTimeout(function () { svg.classList.remove('catch'); }, 2600);
            setTimeout(function () { svg.classList.remove('caught'); }, 3300);
        };

        if (footMark && 'IntersectionObserver' in window) {
            var shown = false;
            var footIo = new IntersectionObserver(function (entries) {
                if (!entries[0].isIntersecting || shown) return;
                shown = true;
                footMark.classList.add('in');
                setTimeout(function () { catchIt(footMark); }, 1900);
                footIo.disconnect();
            }, { threshold: 0.4 });
            footIo.observe(footMark);

            footLogo.addEventListener('mouseenter', function () { if (shown) catchIt(footMark); });
            footLogo.addEventListener('click', function (e) {
                if (!e.target.closest('a')) catchIt(footMark);
            });
        } else if (footMark) {
            footMark.classList.add('in');
        }
    }

    /* ---- Reveal on scroll -------------------------------------------- */
    var reveals = document.querySelectorAll('.reveal');
    if ('IntersectionObserver' in window && reveals.length) {
        var io = new IntersectionObserver(function (entries) {
            entries.forEach(function (entry) {
                if (entry.isIntersecting) {
                    entry.target.classList.add('in');
                    io.unobserve(entry.target);
                }
            });
        }, { rootMargin: '0px 0px -8% 0px', threshold: 0.08 });
        reveals.forEach(function (el) { io.observe(el); });
    } else {
        reveals.forEach(function (el) { el.classList.add('in'); });
    }

    /* ---- Busy state on submit ------------------------------------------
       Same behaviour as before the redesign: a submit button shows a spinner
       and its own wording (or data-loading-text). Forms that manage their own
       state (the scanner) opt out with data-no-busy. */
    document.querySelectorAll('form:not([data-no-busy])').forEach(function (form) {
        form.addEventListener('submit', function () {
            var btn = form.querySelector('button[type="submit"]');
            if (!btn || btn.disabled) return;
            var busy = btn.dataset.loadingText || btn.textContent.trim();
            btn.dataset.originalText = btn.innerHTML;
            btn.innerHTML = '<span class="btn-spinner" aria-hidden="true"></span>' + busy;
            btn.disabled = true;
        });
    });

    // Restore buttons if the page comes back from the back/forward cache.
    window.addEventListener('pageshow', function (e) {
        if (!e.persisted) return;
        document.querySelectorAll('button[data-original-text]').forEach(function (btn) {
            btn.innerHTML = btn.dataset.originalText;
            btn.disabled = false;
        });
    });
})();
