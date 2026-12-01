{{--
    Frame for every admin page: heading, section tabs, content.

    Sections a page can fill:
      admin-back      optional link above the heading
      admin-eyebrow   small label above the heading (default "Admin")
      admin-heading   the h1
      admin-lead      optional paragraph under the heading
      admin-actions   optional buttons on the right of the heading
      admin-content   the page itself
--}}
@extends('layouts.site')

@push('styles')
    <link rel="stylesheet" href="{{ asset('css/evidence.css') }}?v=3">
    <link rel="stylesheet" href="{{ asset('css/admin.css') }}?v=10">
    <meta name="robots" content="noindex">
    {{-- Read by the sign-out countdown in admin.js. --}}
    <meta name="admin-idle" content="{{ \App\Http\Middleware\EnforceAdminSession::idleSeconds() }}">
    <meta name="admin-session" content="{{ route('admin.session') }}">
    <meta name="admin-login" content="{{ route('login') }}">
@endpush

@section('content')
    <div class="container">
        <header class="page-head" style="padding-bottom: 32px;">
            @yield('admin-back')
            <div class="page-head-row" @hasSection('admin-back') style="margin-top: 20px;" @endif>
                <div>
                    <div class="eyebrow">@yield('admin-eyebrow', 'Admin')</div>
                    <h1>@yield('admin-heading')</h1>
                    @hasSection('admin-lead')
                        <p class="lead">@yield('admin-lead')</p>
                    @endif
                </div>
                @yield('admin-actions')
            </div>
        </header>

        <nav class="admin-tabs" aria-label="Admin sections">
            @foreach ([
                ['admin.dashboard', 'admin.dashboard', 'bar-chart', 'Overview'],
                ['admin.threats', 'admin.threats', 'radar', 'Threat intel'],
                ['admin.scans.index', 'admin.scans.*', 'file-search', 'Cases'],
                ['admin.users.index', 'admin.users.*', 'user', 'Users'],
                ['admin.audit', 'admin.audit', 'clipboard-check', 'Audit log'],
            ] as [$route, $pattern, $icon, $name])
                <a href="{{ route($route) }}" class="{{ request()->routeIs($pattern) ? 'is-active' : '' }}" @if (request()->routeIs($pattern)) aria-current="page" @endif>
                    <x-icon :name="$icon" />
                    {{ $name }}
                </a>
            @endforeach
        </nav>

        <div class="page-body">
            @yield('admin-content')
        </div>
    </div>
@endsection

@push('scripts')
    <script src="{{ asset('js/admin.js') }}?v=3" defer></script>
@endpush
