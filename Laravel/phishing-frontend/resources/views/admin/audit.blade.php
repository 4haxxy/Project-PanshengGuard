@extends('admin.layout')

@section('title', 'Audit log — Admin — PanshengGuard')
@section('admin-heading', 'Audit log')
@section('admin-lead', 'Every action taken by an administrator, newest first. Entries cannot be edited, and each one hashes the entry before it, so a change anywhere breaks the chain from that point on.')

@section('admin-content')
    <div class="ev-status {{ $verification['intact'] ? 'is-ok' : 'is-bad' }}" role="status">
        <x-icon :name="$verification['intact'] ? 'shield-check' : 'shield-x'" />
        <div>
            @if ($verification['intact'])
                <h2>Audit log intact</h2>
                <p>
                    All {{ $verification['count'] }} entries recomputed and linked.
                    @if ($verification['head'])
                        Latest hash <span class="ev-hash">{{ substr($verification['head'], 0, 16) }}&hellip;</span>
                    @endif
                </p>
            @else
                <h2>Audit log has been tampered with</h2>
                <p>The chain breaks at entry #{{ $verification['broken_at'] }}: that entry, or one before it, was changed or removed outside the application.</p>
            @endif
        </div>
    </div>

    <div style="margin-top: 24px;">
        @include('admin.partials.audit-table', [
            'entries' => $entries,
            'tz' => $tz,
            'brokenAt' => $verification['broken_at'],
        ])
        {{ $entries->links() }}
    </div>
@endsection
