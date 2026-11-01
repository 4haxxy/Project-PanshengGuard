@extends('layouts.site')

@section('title', 'Gmail extension — PanshengGuard')

@section('content')

@php
    // Arriving from a "Download extension" button elsewhere on the site.
    $autoDownload = $version && request()->boolean('download');
@endphp

<div class="container">
    <header class="page-head">
        <div class="eyebrow">Gmail extension</div>
        <h1 style="max-width: 18ch;">Check emails without leaving Gmail.</h1>
        <p class="lead">
            The extension adds a <strong>Scan with PanshengGuard</strong> button to the email you are reading.
            The verdict appears inside the message, and every scan is saved to your history.
        </p>

        @if ($version)
            <div class="btn-row" style="margin-top: 28px;">
                <a href="{{ route('extension.download') }}" class="btn btn-primary btn-lg btn-label-caps">
                    <x-icon name="download" />
                    Download extension
                </a>
                <span style="color: var(--text-3); font-size: 0.88rem;">
                    Version {{ $version }} &middot; Chrome, Edge and other Chromium browsers on a computer
                </span>
            </div>

            @if ($autoDownload)
                <div class="alert alert-success" style="margin-top: 20px; max-width: 640px;">
                    <x-icon name="download" />
                    <span>Your download is starting. When it finishes, follow the steps below.</span>
                </div>
            @endif
        @else
            <div class="alert alert-error" style="margin-top: 28px; max-width: 640px;">
                <x-icon name="alert-circle" />
                <span>The download is not available on this server. Load the project&rsquo;s <code>extension</code> folder instead.</span>
            </div>
        @endif
    </header>

    <div class="page-body">
        <section class="split reveal">
            <div>
                <div class="eyebrow">01</div>
                <h2>Install it</h2>
            </div>
            <div class="split-body">
                <ol class="num-list">
                    <li><span>
                        Right-click the downloaded zip and choose <strong>Extract All</strong>. Keep the extracted
                        folder &mdash; Chrome runs the extension from it, so deleting the folder removes the extension.
                    </span></li>
                    <li><span>
                        Open a new tab, paste this address and press Enter. Chrome does not let websites open it
                        for you. In Edge, use <code>edge://extensions</code>.
                        <span class="btn-row" style="margin-top: 10px;">
                            <code style="user-select: all;">chrome://extensions</code>
                            <button type="button" class="btn btn-sm btn-secondary" data-copy="chrome://extensions">Copy</button>
                        </span>
                    </span></li>
                    <li><span>Turn on <strong>Developer mode</strong> in the top-right corner.</span></li>
                    <li><span>
                        Click <strong>Load unpacked</strong> and choose the extracted folder &mdash; the one with
                        <code>manifest.json</code> inside.
                    </span></li>
                    <li><span>
                        Click the puzzle-piece icon next to the address bar and pin <strong>PanshengGuard</strong>, so
                        its icon stays in the toolbar.
                    </span></li>
                </ol>
            </div>
        </section>

        <section class="split reveal">
            <div>
                <div class="eyebrow">02</div>
                <h2>Connect your account</h2>
            </div>
            <div class="split-body">
                <ol class="num-list">
                    <li><span>
                        @auth
                            Open <a href="{{ route('profile.edit') }}#extension">Settings</a>
                        @else
                            <a href="{{ route('login') }}">Sign in</a> or <a href="{{ route('register') }}">create an account</a>, then open Settings
                        @endauth
                        and press <strong>Generate token</strong> under <strong>Browser extension</strong>. Copy the
                        token &mdash; it is shown only once.
                    </span></li>
                    <li><span>
                        Click the PanshengGuard icon in the toolbar, paste the token into <strong>API token</strong>
                        and press <strong>Save</strong>. The server address is already filled in.
                    </span></li>
                    <li><span>Press <strong>Test connection</strong>. It should say <em>Connected as</em> followed by your name.</span></li>
                </ol>
            </div>
        </section>

        <section class="split reveal">
            <div>
                <div class="eyebrow">03</div>
                <h2>Scan an email</h2>
            </div>
            <div class="split-body">
                <p>
                    Open an email in Gmail and press <strong>Scan with PanshengGuard</strong> above the message. The
                    phrases behind the verdict are highlighted inside the email, and <strong>View full report</strong>
                    opens the saved result on this site. If the button does not appear, refresh Gmail, or paste the
                    email into the extension&rsquo;s popup instead.
                </p>
                <p style="margin-top: 16px;">
                    The extension reads an email only when you press its button. See the
                    <a href="{{ route('privacy') }}">privacy policy</a> for what is sent and kept.
                </p>
            </div>
        </section>

        <section class="split reveal">
            <div>
                <div class="eyebrow">04</div>
                <h2>Updating</h2>
            </div>
            <div class="split-body">
                <p>
                    Download the zip again and extract it over the same folder. Then press the reload icon on the
                    PanshengGuard card in <code>chrome://extensions</code> and refresh Gmail.
                </p>
            </div>
        </section>
    </div>
</div>

@endsection

@push('scripts')
    <script>
        document.querySelectorAll('[data-copy]').forEach((button) => {
            button.addEventListener('click', async () => {
                try {
                    await navigator.clipboard.writeText(button.dataset.copy);
                    button.textContent = 'Copied';
                } catch (e) {
                    button.textContent = 'Select it and copy';
                }
                setTimeout(() => { button.textContent = 'Copy'; }, 1600);
            });
        });

        @if ($autoDownload)
            // Start the download but stay on this page: a zip on its own does
            // not tell anyone about "Load unpacked".
            window.addEventListener('load', () => {
                window.location.assign(@json(route('extension.download')));
            });
        @endif
    </script>
@endpush
