@extends('admin.layout')

@section('title', 'Case ' . $scan->caseNumber() . ' — Admin — PanshengGuard')
@section('admin-eyebrow', 'Admin · Case')
@section('admin-heading', $scan->caseNumber())

@php
    $local = fn ($dt) => $dt ? $dt->copy()->setTimezone($tz)->format('d M Y, H:i:s') . ' (UTC' . $dt->copy()->setTimezone($tz)->format('P') . ')' : '—';
    $sourceNames = ['web' => 'Pasted on the PanshengGuard website', 'extension' => 'PanshengGuard Gmail extension', 'eml' => 'Original email file (.eml) uploaded to PanshengGuard'];
    $tqLabels = ['urgency' => 'Urgency', 'authority' => 'False Authority', 'fear' => 'Fear', 'scarcity' => 'Scarcity'];
    $found = collect($scan->techniques ?? [])->filter(fn ($hits) => is_array($hits) && count($hits) > 0);
@endphp

@section('admin-back')
    <a href="{{ route('admin.scans.index') }}" class="auth-back">
        <x-icon name="arrow-left" />
        All cases
    </a>
@endsection

@section('admin-actions')
    <x-risk-badge :probability="$scan->probability" suffix=" probability" />
@endsection

@section('admin-content')
    <div class="admin-note">
        <x-icon name="info" />
        <span>Your visit is on record: opening this case added a <b>Viewed by administrator</b> entry to its custody log, which the owner sees in their history, and an entry to the admin audit log.</span>
    </div>

    <div class="ev-status {{ $verification['intact'] ? 'is-ok' : 'is-bad' }}" role="status">
        <x-icon :name="$verification['intact'] ? 'shield-check' : 'shield-x'" />
        <div>
            <h2>{{ $verification['intact'] ? 'Integrity verified' : 'Integrity check failed' }}</h2>
            <p>
                Seal {{ $verification['seal_ok'] ? 'matches' : 'does not match: the findings were changed after sealing' }} &middot;
                custody chain {{ $verification['chain_ok'] ? 'intact (' . $verification['events']->count() . ' entries)' : 'broken at entry #' . ($verification['broken_at'] ?? '?') }}
            </p>
        </div>
    </div>

    <ul class="ev-facts">
        <li>
            <span class="k">Owner</span>
            <span>
                @if ($scan->user)
                    {{ $scan->user->name }} &middot; {{ $scan->user->email }}
                    &middot; <a href="{{ route('admin.scans.index', ['user' => $scan->user_id]) }}">their other cases</a>
                @elseif ($scan->user_id)
                    Deleted account
                @else
                    Guest (not signed in)
                @endif
            </span>
        </li>
        <li><span class="k">Analysed</span><span>{{ $local($scan->created_at) }}</span></li>
        <li><span class="k">Acquisition method</span><span>{{ $sourceNames[$scan->evidence_source] ?? 'Not recorded (scan predates evidence capture)' }}</span></li>
        <li>
            <span class="k">Verdict</span>
            <span><b>{{ $scan->label }}</b> &middot; phishing probability {{ number_format(round($scan->probability * 100) / 10, 1) }}/10 &middot; {{ $scan->risk }} &middot; sophistication {{ number_format($scan->sophistication_score, 1) }}</span>
        </li>
        <li>
            <span class="k">Campaign</span>
            <span>
                @if ($campaign)
                    <a href="{{ route('admin.threats') }}#{{ $campaign['key'] }}"><b>{{ $campaign['title'] }}</b></a>
                    <span class="text-muted">({{ $campaign['key'] }})</span><br>
                    <span class="field-hint">
                        {{ $campaign['reports'] }} reports from {{ $campaign['reporters'] }} reporter{{ $campaign['reporters'] === 1 ? '' : 's' }},
                        first seen {{ $campaign['first_seen']->copy()->setTimezone($tz)->format('d M Y') }}
                    </span>
                    @if ($campaign['active']) <span class="pill is-bad">Active</span> @endif
                    @if ($campaign['mixed']) <span class="pill is-warn">Verdicts disagree</span> @endif
                @else
                    <span class="text-muted">Not part of a known campaign</span>
                @endif
            </span>
        </li>
        <li>
            <span class="k">Brands named</span>
            <span class="chip-row">
                @forelse ($brands as $name => $info)
                    <span class="chip">{{ $name }}</span>
                    @foreach ($info['lookalikes'] as $host)
                        <span class="chip chip-mono chip-bad" title="Poses as {{ $name }}">{{ $host }}</span>
                    @endforeach
                @empty
                    <span class="text-muted">None recognised</span>
                @endforelse
            </span>
        </li>
        <li>
            <span class="k">Tactics</span>
            <span class="chip-row">
                @forelse ($found as $technique => $hits)
                    <span class="tq-chip tq-{{ $technique }}" title="{{ implode(', ', $hits) }}">{{ $tqLabels[$technique] ?? ucfirst($technique) }}</span>
                @empty
                    <span class="text-muted">None found</span>
                @endforelse
            </span>
        </li>
        <li>
            <span class="k">Red flags</span>
            <span>
                @if (!empty($scan->signals))
                    <ul class="signal-list">
                        @foreach ($scan->signals as $signal)
                            <li>{{ $signal }}</li>
                        @endforeach
                    </ul>
                @else
                    <span class="text-muted">None</span>
                @endif
            </span>
        </li>
        <li>
            <span class="k">Links (VirusTotal)</span>
            <span>
                @forelse ($scan->url_results ?? [] as $result)
                    <div>
                        <span class="ev-hash">{{ $result['url'] ?? '' }}</span>
                        @php $status = $result['status'] ?? 'error'; @endphp
                        <span class="pill {{ match ($status) { 'malicious' => 'is-bad', 'suspicious' => 'is-warn', 'clean' => 'is-ok', default => '' } }}">
                            {{ $status === 'error' ? 'Not checked' : ucfirst($status) }}
                            @if (($result['total'] ?? 0) > 0)
                                &middot; {{ $result['malicious'] ?? 0 }}/{{ $result['total'] }}
                            @endif
                        </span>
                    </div>
                @empty
                    <span class="text-muted">No links checked</span>
                @endforelse
                @if ($scan->link_trusted !== null)
                    <div class="field-hint" style="margin-top: 6px;">{{ $scan->link_trusted ? 'All links go to known, trusted domains.' : 'At least one link goes to an unknown domain.' }}</div>
                @endif
            </span>
        </li>
        <li>
            <span class="k">Masked excerpt</span>
            <span><pre class="excerpt-box">{{ $scan->email_snippet }}</pre></span>
        </li>
        <li><span class="k">Evidence SHA-256</span><span class="ev-hash">{{ $scan->evidence_sha256 ?? 'Not recorded (scan predates evidence capture)' }}</span></li>
        <li><span class="k">Record seal</span><span class="ev-hash">{{ $scan->seal_sha256 ?? '—' }}</span></li>
    </ul>

    <section class="settings-section ev-wide" style="margin-top: 48px;">
        <div class="aside">
            <h2>Chain of custody</h2>
            <p>Every step this evidence went through, including administrator access. Each entry's hash covers the entry before it.</p>
            @if ($scan->verify_token)
                <div class="ev-actions">
                    <a href="{{ route('evidence.verify', $scan->verify_token) }}" class="btn btn-secondary btn-sm" target="_blank" rel="noopener">
                        <x-icon name="external-link" />
                        Public verification page
                    </a>
                </div>
            @endif
        </div>
        <div class="body">
            @include('partials.custody-log', [
                'events' => $verification['events'],
                'brokenAt' => $verification['broken_at'],
                'tz' => $tz,
            ])
        </div>
    </section>
@endsection
