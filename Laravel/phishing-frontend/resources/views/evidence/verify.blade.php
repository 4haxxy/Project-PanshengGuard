@extends('layouts.site')

@section('title', 'Verify evidence report ' . $scan->caseNumber() . ' — PanshengGuard')

@push('styles')
    <link rel="stylesheet" href="{{ asset('css/evidence.css') }}?v=3">
    <meta name="robots" content="noindex">
@endpush

@php
    $local = fn ($dt) => $dt ? $dt->copy()->setTimezone($tz)->format('d M Y, H:i:s') . ' (UTC' . $dt->copy()->setTimezone($tz)->format('P') . ')' : '—';
    $probScore = round(((float) $scan->probability) * 100) / 10;
    $sourceNames = ['web' => 'Pasted on the PanshengGuard website', 'extension' => 'PanshengGuard Gmail extension', 'eml' => 'Original email file (.eml) uploaded to PanshengGuard'];

    if ($printed === 'match' && $verification['intact']) {
        [$state, $icon, $title, $text] = ['is-ok', 'shield-check', 'Verified: this printed report matches the sealed record',
            "Export #{$printedSequence} is in the custody chain, the findings are unchanged since they were sealed, and every log entry still checks out."];
    } elseif ($printed !== null) {
        [$state, $icon, $title, $text] = ['is-bad', 'shield-x', 'Not verified: this printed report does not match the record',
            'The report may have been altered, or the stored record was changed after the report was generated. Do not rely on this copy.'];
    } elseif ($verification['intact']) {
        [$state, $icon, $title, $text] = ['is-ok', 'shield-check', 'Record intact',
            'The findings are unchanged since they were sealed and every custody entry still checks out. Scan the QR code on a printed report to check that copy as well.'];
    } else {
        [$state, $icon, $title, $text] = ['is-bad', 'shield-x', 'Integrity check failed',
            'The stored record or its custody log was changed after it was sealed.'];
    }
@endphp

@section('content')
    <div class="container">
        <header class="page-head" style="padding-bottom: 32px;">
            <div class="eyebrow">Evidence verification</div>
            <h1>Case {{ $scan->caseNumber() }}</h1>
            <p class="lead">Checks a PanshengGuard evidence report against the sealed record and its chain-of-custody log.</p>
        </header>

        <div class="page-body">
            <div class="ev-status {{ $state }}" role="status">
                <x-icon :name="$icon" />
                <div>
                    <h2>{{ $title }}</h2>
                    <p>{{ $text }}</p>
                </div>
            </div>

            <ul class="ev-facts">
                <li><span class="k">Evidence acquired</span><span>{{ $local($scan->created_at) }}</span></li>
                <li><span class="k">Acquisition method</span><span>{{ $sourceNames[$scan->evidence_source] ?? 'Not recorded (scan predates evidence capture)' }}</span></li>
                <li><span class="k">Verdict</span><span><b>{{ $scan->label }}</b> &middot; phishing probability {{ number_format($probScore, 1) }}/10</span></li>
                <li>
                    <span class="k">Evidence SHA-256</span>
                    <span class="ev-hash">{{ $scan->evidence_sha256 ?? 'Not recorded' }}</span>
                </li>
                <li>
                    <span class="k">Record seal</span>
                    <span>
                        <span class="ev-hash">{{ $scan->seal_sha256 }}</span><br>
                        @if ($verification['seal_ok'])
                            <span class="ev-ok">&#10003; Recomputed seal matches</span>
                        @else
                            <span class="ev-bad">&#10007; Recomputed seal does not match: the findings were changed</span>
                        @endif
                    </span>
                </li>
                <li>
                    <span class="k">Custody chain</span>
                    <span>
                        @if ($verification['chain_ok'])
                            <span class="ev-ok">&#10003; Intact: {{ $verification['events']->count() }} entries, every hash recomputed</span>
                        @else
                            <span class="ev-bad">&#10007; Broken at entry #{{ $verification['broken_at'] ?? '?' }}</span>
                        @endif
                    </span>
                </li>
            </ul>

            <section class="settings-section ev-wide" style="margin-top: 48px;">
                <div class="aside">
                    <h2>Chain of custody</h2>
                    <p>Every step this evidence went through. Each entry's hash covers the entry before it, so a change anywhere breaks the chain from that point on.</p>
                </div>
                <div class="body">
                    @include('partials.custody-log', [
                        'events' => $verification['events'],
                        'brokenAt' => $verification['broken_at'],
                        'tz' => $tz,
                    ])
                </div>
            </section>

            @if ($scan->evidence_sha256)
                <section class="settings-section">
                    <div class="aside">
                        <h2>Check your copy</h2>
                        @if ($scan->evidence_source === 'eml')
                            <p>Choose the original email file (.eml) to confirm it is the one that was analysed. The hash is computed in your browser; the file is not sent anywhere.</p>
                        @else
                            <p>Paste the original email to confirm it is the one that was analysed. The hash is computed in your browser; the text is not sent anywhere.</p>
                        @endif
                    </div>
                    <div class="body">
                        <form class="ev-check" data-evidence-check data-no-busy data-expected="{{ $scan->evidence_sha256 }}">
                            @if ($scan->evidence_source === 'eml')
                                <label for="evidenceFile">Original email file</label>
                                <input type="file" id="evidenceFile" accept=".eml,message/rfc822">
                            @else
                                <label for="evidenceText" class="sr-only">Original email text</label>
                                <textarea id="evidenceText" rows="7" placeholder="Paste the original email here…"></textarea>
                            @endif
                            <div class="ev-check-row">
                                <button type="submit" class="btn btn-secondary">
                                    <x-icon name="file-search" />
                                    Compare SHA-256
                                </button>
                                <div class="ev-check-result" data-evidence-result aria-live="polite"></div>
                            </div>
                        </form>
                    </div>
                </section>
            @endif

            <p class="ev-note">
                Prepared following the digital evidence handling principles of ISO/IEC 27037:2012.
                PanshengGuard is a final-year project prototype; its reports are not certified for use as legal evidence.
            </p>
        </div>
    </div>
@endsection

@push('scripts')
    <script src="{{ asset('js/verify.js') }}?v=2" defer></script>
@endpush
