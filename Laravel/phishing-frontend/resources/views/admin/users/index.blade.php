@extends('admin.layout')

@section('title', 'Users — Admin — PanshengGuard')
@section('admin-heading', 'Users')
@section('admin-lead', 'Accounts registered on PanshengGuard. Disabling an account signs it out everywhere and stops its extension token working. Admin rights are granted only from the server, with php artisan pansheng:admin.')

@php
    $local = fn ($dt) => $dt ? \Illuminate\Support\Carbon::parse($dt)->setTimezone($tz)->format('d M Y') : '—';
@endphp

@section('admin-content')
    <form method="GET" action="{{ route('admin.users.index') }}" class="filter-bar is-compact" data-no-busy>
        <div>
            <label for="q">Search</label>
            <input type="search" id="q" name="q" value="{{ $q }}" placeholder="Name or email address">
        </div>
        <div class="filter-actions">
            <button type="submit" class="btn btn-secondary">
                <x-icon name="search" />
                Search
            </button>
            @if ($q !== '')
                <a href="{{ route('admin.users.index') }}" class="btn btn-ghost">Reset</a>
            @endif
        </div>
    </form>

    <div class="admin-table-wrap">
        <table class="admin-table stack">
            <thead>
                <tr>
                    <th>User</th>
                    <th>Joined</th>
                    <th>Cases</th>
                    <th>Last analysis</th>
                    <th>Extension</th>
                    <th style="text-align: right;">Actions</th>
                </tr>
            </thead>
            <tbody>
                @forelse ($users as $user)
                    @php $isSelf = $user->is(auth()->user()); @endphp
                    <tr>
                        <td class="primary">
                            {{ $user->name }}
                            <span class="sub">{{ $user->email }}</span>
                            <span class="badges">
                                @if ($user->isAdmin())
                                    <span class="pill is-accent">Admin{{ $isSelf ? ' (you)' : '' }}</span>
                                @endif
                                @if ($user->isDisabled())
                                    <span class="pill is-bad" title="Disabled {{ $user->disabled_at->copy()->setTimezone($tz)->format('d M Y, g:i A') }}">Disabled</span>
                                @endif
                                @if ($user->google_id)
                                    <span class="pill">Google</span>
                                @endif
                                @if (!$user->email_verified_at)
                                    <span class="pill is-warn">Email not verified</span>
                                @endif
                            </span>
                        </td>
                        <td class="nowrap" data-label="Joined">{{ $local($user->created_at) }}</td>
                        <td class="num" data-label="Cases">
                            @if ($user->scans_count > 0)
                                <a href="{{ route('admin.scans.index', ['user' => $user->id]) }}">{{ $user->scans_count }}</a>
                            @else
                                0
                            @endif
                        </td>
                        <td class="nowrap" data-label="Last analysis">{{ $local($user->scans_max_created_at) }}</td>
                        <td class="nowrap" data-label="Extension">
                            @if ($user->hasApiToken())
                                <span class="pill is-ok">Connected</span>
                                <span class="sub">since {{ $local($user->api_token_created_at) }}</span>
                            @else
                                <span class="text-muted">No token</span>
                            @endif
                        </td>
                        <td class="bare">
                            <div class="actions">
                                @if ($user->hasApiToken())
                                    <form method="POST" action="{{ route('admin.users.revoke-token', $user) }}" data-no-busy
                                          data-confirm="Revoke {{ $user->name }}'s extension token? The extension stops working until they generate a new one.">
                                        @csrf
                                        <button type="submit" class="btn btn-ghost btn-sm">
                                            <x-icon name="key" />
                                            Revoke token
                                        </button>
                                    </form>
                                @endif

                                @if ($user->isDisabled())
                                    <form method="POST" action="{{ route('admin.users.enable', $user) }}">
                                        @csrf
                                        <button type="submit" class="btn btn-secondary btn-sm" data-loading-text="Enabling…">
                                            <x-icon name="check" />
                                            Re-enable
                                        </button>
                                    </form>
                                @elseif (!$user->isAdmin())
                                    <form method="POST" action="{{ route('admin.users.disable', $user) }}" data-no-busy
                                          data-confirm="Disable {{ $user->name }}? They are signed out everywhere and cannot sign in or use the extension. Reason (optional, recorded in the audit log):">
                                        @csrf
                                        <input type="hidden" name="reason" value="">
                                        <button type="submit" class="btn btn-danger btn-sm">
                                            <x-icon name="lock" />
                                            Disable
                                        </button>
                                    </form>
                                @endif
                            </div>
                        </td>
                    </tr>
                @empty
                    <tr><td colspan="6" class="empty">{{ $q !== '' ? 'No user matches that search.' : 'No users yet.' }}</td></tr>
                @endforelse
            </tbody>
        </table>
    </div>

    {{ $users->links() }}
@endsection
