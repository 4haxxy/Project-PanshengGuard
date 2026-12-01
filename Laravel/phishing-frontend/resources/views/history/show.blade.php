@extends('layouts.site')

@section('title', 'Full Report — PanshengGuard')

@section('content')

    <div class="container">
        <header class="page-head" style="padding-bottom: 32px;">
            <a href="{{ route('history') }}" class="auth-back">
                <x-icon name="arrow-left" />
                Analysis history
            </a>
            <div class="page-head-row" style="margin-top: 20px;">
                <div>
                    <div class="eyebrow">Full report &middot; #{{ $scan->id }}</div>
                    <h1>PanshengGuard report</h1>
                </div>
                <x-risk-badge :probability="$scan->probability" suffix=" probability" />
            </div>
        </header>

        <div class="page-body">
            @include('partials.verdict', [
                'label'          => $scan->label,
                'risk'           => $scan->risk,
                'probability'    => $scan->probability,
                'sophistication' => $scan->sophistication_score,
                'techniques'     => $scan->techniques ?? [],
                'tips'           => $scan->tips ?? [],
                'checklist'      => $scan->checklist ?? [],
                'urlResults'     => $scan->url_results ?? [],
                'signals'        => $scan->signals ?? [],
                'linkTrusted'    => $scan->link_trusted,
                'cleanTokens'    => $scan->clean_tokens,
                'emailText'      => $scan->email_snippet,
                'emailIsExcerpt' => true,
                'animate'        => false,
                'scannedAt'      => $scan->created_at->format('d M Y, g:i A'),
                'context'        => 'history',
                'intel'          => $intel ?? null,
                'eml'            => $scan->eml_report,
            ])

            <section class="settings-section ev-wide" id="evidence" style="margin-top: 64px;">
                <div class="aside">
                    <h2>Evidence &amp; chain of custody</h2>
                    <p>A hash-linked record of everything that happened to this email's evidence. Generate a PDF report to hand over to your bank, IT team or NSRC, with a QR code anyone can scan to verify it.</p>
                </div>
                <div class="body">
                    @if ($verification === null)
                        <div class="ev-status is-warn">
                            <x-icon name="alert-triangle" />
                            <div>
                                <h3>Not sealed yet</h3>
                                <p>This scan was made before evidence capture was added, so the original email's hash was not recorded. Generating a report seals the findings now, and the report says so.</p>
                            </div>
                        </div>
                    @else
                        <div class="ev-status {{ $verification['intact'] ? 'is-ok' : 'is-bad' }}">
                            <x-icon :name="$verification['intact'] ? 'shield-check' : 'shield-x'" />
                            <div>
                                <h3>{{ $verification['intact'] ? 'Integrity verified' : 'Integrity check failed' }}</h3>
                                <p>
                                    Case {{ $scan->caseNumber() }} &middot;
                                    seal {{ $verification['seal_ok'] ? 'matches' : 'does not match' }} &middot;
                                    custody chain {{ $verification['chain_ok'] ? 'intact (' . $verification['events']->count() . ' entries)' : 'broken at entry #' . ($verification['broken_at'] ?? '?') }}
                                </p>
                            </div>
                        </div>

                        <ul class="ev-facts">
                            <li><span class="k">Evidence SHA-256</span><span class="ev-hash">{{ $scan->evidence_sha256 ?? 'Not recorded (scan predates evidence capture)' }}</span></li>
                            <li><span class="k">Record seal</span><span class="ev-hash">{{ $scan->seal_sha256 }}</span></li>
                        </ul>

                        @include('partials.custody-log', [
                            'events' => $verification['events'],
                            'brokenAt' => $verification['broken_at'],
                            'tz' => $tz,
                        ])
                    @endif

                    <div class="ev-actions">
                        {{-- data-no-busy: the response is a file download, so the page
                             never reloads to reset a spinner. --}}
                        <form method="POST" action="{{ route('history.evidence', $scan) }}" data-no-busy>
                            @csrf
                            <button type="submit" class="btn btn-primary">
                                <x-icon name="download" />
                                Download evidence report (PDF)
                            </button>
                        </form>
                        @if ($scan->verify_token)
                            <a href="{{ route('evidence.verify', $scan->verify_token) }}" class="btn btn-secondary" target="_blank" rel="noopener">
                                <x-icon name="shield-check" />
                                Open verification page
                            </a>
                        @endif
                    </div>
                    <p class="field-hint">Each download is recorded in the custody log above. Reload this page after downloading to see the new entry.</p>
                </div>
            </section>

            <section class="settings-section is-danger">
                <div class="aside">
                    <h2>Remove this scan</h2>
                    <p>Deleting this record removes the stored excerpt of the email, its assessment and its custody log. Evidence reports already printed will no longer verify. This cannot be undone.</p>
                </div>
                <div class="body">
                    <form method="POST"
                          action="{{ route('history.destroy', $scan) }}"
                          onsubmit="return confirm('Delete this scan permanently? This cannot be undone.');">
                        @csrf
                        @method('DELETE')
                        <button type="submit" class="btn btn-danger" data-loading-text="Deleting…">
                            <x-icon name="trash" />
                            Delete this scan
                        </button>
                    </form>
                </div>
            </section>
        </div>
    </div>

@endsection

@push('styles')
    <link rel="stylesheet" href="{{ asset('css/evidence.css') }}?v=3">
@endpush

@push('scripts')
    <script src="{{ asset('js/scanner.js') }}?v=5" defer></script>
@endpush
