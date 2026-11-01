@extends('layouts.site')

@section('title', 'Phone app — PanshengGuard')

@section('content')

<div class="container">
    <header class="page-head">
        <div class="eyebrow">On your phone</div>
        <h1 style="max-width: 18ch;">PanshengGuard on your phone.</h1>
        <p class="lead">
            Add it to your home screen and it opens like an app &mdash; no app store needed. On Android you can
            send an email straight from Gmail to PanshengGuard.
        </p>

        {{-- Shown by the script below when the browser offers its own install
             prompt (Chrome and Edge on Android). Elsewhere the steps apply. --}}
        <div class="btn-row" style="margin-top: 28px;" data-install-row hidden>
            <button type="button" class="btn btn-primary btn-lg btn-label-caps" data-install>
                <x-icon name="download" />
                Install the app
            </button>
        </div>

        <div class="alert alert-success" style="margin-top: 28px; max-width: 640px;" data-installed hidden>
            <x-icon name="check-circle" />
            <span>You are using the app. To check an email, share it to PanshengGuard or paste it into the scanner.</span>
        </div>
    </header>

    <div class="page-body">
        <section class="split reveal">
            <div>
                <div class="eyebrow">01</div>
                <h2>Android</h2>
            </div>
            <div class="split-body">
                <ol class="num-list">
                    <li><span>
                        Open <strong>pansheng.my</strong> in Chrome. Tap <strong>Install the app</strong> above, or
                        open Chrome&rsquo;s <strong>&#8942;</strong> menu and tap <strong>Add to Home screen</strong>,
                        then <strong>Install</strong>.
                    </span></li>
                    <li><span>
                        In the Gmail app, open the email. Press and hold on its text, tap <strong>Select all</strong>,
                        then <strong>Share</strong> and choose <strong>PanshengGuard</strong>.
                    </span></li>
                    <li><span>The email appears in the scanner. Tap <strong>Analyze email</strong>.</span></li>
                </ol>
            </div>
        </section>

        <section class="split reveal">
            <div>
                <div class="eyebrow">02</div>
                <h2>iPhone</h2>
            </div>
            <div class="split-body">
                <ol class="num-list">
                    <li><span>
                        Open <strong>pansheng.my</strong> in Safari. Tap the <strong>Share</strong> button, then
                        <strong>Add to Home Screen</strong> and <strong>Add</strong>.
                    </span></li>
                    <li><span>
                        In Gmail or Mail, open the email. Press and hold on its text, tap <strong>Select All</strong>,
                        then <strong>Copy</strong>.
                    </span></li>
                    <li><span>
                        Open PanshengGuard from your home screen, tap <strong>Paste</strong> in the scanner, then
                        <strong>Analyze email</strong>.
                    </span></li>
                </ol>
                <p style="margin-top: 16px;">
                    iPhones do not let a home-screen app appear in the Share menu, so the email travels by copy and
                    paste instead.
                </p>
            </div>
        </section>

        <section class="split reveal">
            <div>
                <div class="eyebrow">03</div>
                <h2>Good to know</h2>
            </div>
            <div class="split-body">
                <p>
                    The app is this website in its own window, so it needs an internet connection and stays in step
                    with your account: sign in once and your analyses show up in your history on any device. See the
                    <a href="{{ route('privacy') }}">privacy policy</a> for what is kept.
                </p>
            </div>
        </section>
    </div>
</div>

@endsection

@push('scripts')
    <script>
        (function () {
            var row = document.querySelector('[data-install-row]');
            var button = document.querySelector('[data-install]');
            var installed = document.querySelector('[data-installed]');
            var deferred = null;

            if (window.matchMedia('(display-mode: standalone)').matches || window.navigator.standalone) {
                installed.hidden = false;
                return;
            }

            // Chrome fires this when the site can be installed. Keep the event
            // and show our own button instead of waiting for Chrome's banner.
            window.addEventListener('beforeinstallprompt', function (event) {
                event.preventDefault();
                deferred = event;
                row.hidden = false;
            });

            button.addEventListener('click', function () {
                if (!deferred) return;
                deferred.prompt();
                deferred.userChoice.finally(function () {
                    deferred = null;
                    row.hidden = true;
                });
            });

            window.addEventListener('appinstalled', function () {
                row.hidden = true;
                installed.hidden = false;
            });
        })();
    </script>
@endpush
