{{--
    Shared PanshengGuard report: the result scanner (email + threat assessment)
    followed by the full analysis.

    Rendered by phishing/result.blade.php (fresh analysis, reading the API
    response array) and history/show.blade.php (a saved Scan model). Callers
    normalise their data into the variables below and include this once.

    Everything shown here comes from the existing API response / Scan record.
    The only derived values are the CVSS-style 0.0–10.0 scores, display conversions of the
    existing probability (0–1) and sophistication_score (0–100), one decimal each.

    Expects:
      $label           string  "PHISHING" | "LEGITIMATE"
      $risk            string  the API's own risk label (kept, shown in model details)
      $probability     float   0.0-1.0
      $sophistication  float   0-100
      $techniques      array   technique => list of matched keywords
      $tips            array   list of ['technique', 'warning', 'advice']
      $checklist       array   list of strings
      $urlResults      array   list of ['url', 'status', 'malicious', 'suspicious', 'total']
      $signals         array   plain-English red flags from the features.py block
      $linkTrusted     ?bool   does the mail link to a known-good domain (host-parsed)
      $cleanTokens     ?string the lemmatised text the classifier actually saw
    Optional:
      $emailText       ?string text to show in the email panel
      $emailIsExcerpt  bool    true when $emailText is the stored, masked 200-char snippet
      $animate         bool    replay the scan sequence on load (fresh results only)
      $savedReportUrl  ?string link to the stored report, when there is one
      $evidenceReportUrl ?string POST target for the evidence report PDF, owner only
      $scannedAt       ?string timestamp line for stored reports
      $context         string  'result' | 'history'
      $intel           ?array  App\Services\ThreatIntel::forScan(): seen-before
                               counts, brands named, and each linked domain
--}}

@php
    $emailText      = $emailText ?? null;
    $emailIsExcerpt = $emailIsExcerpt ?? false;
    $animate        = $animate ?? false;
    $savedReportUrl = $savedReportUrl ?? null;
    $evidenceReportUrl = $evidenceReportUrl ?? null;
    $intel          = $intel ?? null;
    $eml            = $eml ?? null;
    $scannedAt      = $scannedAt ?? null;
    $context        = $context ?? 'result';

    // ---- CVSS-style 0.0–10.0 scores (display conversion only) ----
    // Both come straight from the API: phishing probability (0–1) and the
    // sophistication score (0–100), each shown on one decimal out of 10 with
    // the CVSS v3 severity bands: None 0.0 · Low 0.1–3.9 · Medium 4.0–6.9 ·
    // High 7.0–8.9 · Critical 9.0–10.0. Scoring itself is untouched.
    $cvssSeverity = fn (float $v) => match (true) {
        $v <= 0.0 => ['low', 'None'],
        $v < 4.0  => ['low', 'Low'],
        $v < 7.0  => ['moderate', 'Medium'],
        $v < 9.0  => ['high', 'High'],
        default   => ['critical', 'Critical'],
    };
    $probScore = round(((float) $probability) * 100) / 10;
    $sophScore = round((float) $sophistication) / 10;
    [$probBand, $probSev] = $cvssSeverity($probScore);
    [$sophBand, $sophSev] = $cvssSeverity($sophScore);
    $band = $probBand; // the card's accent follows the phishing probability

    $isPhishing = $label === 'PHISHING';

    // Presentation copy for each technique the scoring service can report.
    $techniqueMeta = [
        'urgency'   => ['label' => 'Urgency',         'desc' => 'Pressure to act quickly, before there is time to verify.'],
        'authority' => ['label' => 'False Authority', 'desc' => 'Claims to speak for a bank, government body, or internal department.'],
        'fear'      => ['label' => 'Fear',            'desc' => 'Threats of suspension, loss of access, or consequences.'],
        'scarcity'  => ['label' => 'Scarcity',        'desc' => 'Limited time, one attempt, or an exclusive offer.'],
    ];

    $detected = collect($techniques ?? [])
        ->filter(fn ($hits) => is_array($hits) && count($hits) > 0);

    $tipsByTechnique = collect($tips ?? [])->keyBy('technique');

    $urlResults = $urlResults ?? [];
    $linksChecked = count($urlResults);
    $linksFlagged = collect($urlResults)->filter(fn ($u) => in_array($u['status'] ?? '', ['malicious', 'suspicious'], true))->count();
    $linksClean   = collect($urlResults)->where('status', 'clean')->count();
    $signals = $signals ?? [];
@endphp

{{-- ======================================================================
     Result scanner
     ====================================================================== --}}
<div class="scanner is-result band-{{ $band }}"
     id="resultScanner"
     data-scanner="result"
     data-animate="{{ $animate ? '1' : '0' }}">

    <div class="scanner-bar">
        <span class="scanner-bar-brand"><x-brand-icon /> PanshengGuard</span>
        <span class="scanner-bar-sep" aria-hidden="true"></span>
        <span class="scanner-bar-title" data-scan-title>Threat assessment</span>
        <div class="scanner-bar-right">
            <button type="button" class="skip-btn" data-skip hidden>Skip</button>
            <span class="status-pill is-done" data-scan-status>
                <span class="status-dot"></span>
                <span data-scan-status-text>Complete</span>
            </span>
        </div>
    </div>

    <div class="scanner-grid">
        {{-- LEFT: the email --}}
        <div class="scanner-main">
            <div class="scanner-heading">
                <div class="eyebrow eyebrow-muted eyebrow-plain">{{ $scannedAt ? 'Analyzed ' . $scannedAt : 'Analyzed email' }}</div>
            </div>

            <div class="email-frame">
                <div class="email-frame-head">
                    <span>{{ $emailIsExcerpt ? 'Stored excerpt' : 'Email content' }}</span>
                    <span class="counter" data-phrase-count>
                        {{ $detected->flatten()->count() }} {{ \Illuminate\Support\Str::plural('term', $detected->flatten()->count()) }} matched
                    </span>
                </div>

                <div class="email-doc" data-email-doc>
                    <div class="scanline" aria-hidden="true"></div>
                    @if (filled($emailText))
                        <div class="email-doc-text"
                             data-email-text
                             data-techniques="{{ json_encode($detected->all()) }}">{{ $emailText }}</div>
                    @else
                        <div class="email-doc-text text-muted">The email text is not stored for this scan.</div>
                    @endif
                </div>

                @if ($emailIsExcerpt)
                    <div class="email-doc-note">
                        <x-icon name="lock" />
                        Only the first 200 characters are kept, with personal details masked.
                    </div>
                @endif
            </div>
        </div>

        {{-- RIGHT: threat assessment --}}
        <div class="scanner-side">
            <div class="assessment">
                <div class="assess-progress" data-assess-progress>
                    <div class="side-label">Analysis</div>
                    <ol class="stages">
                        <li class="stage is-done" data-stage="content">
                            <span class="stage-dot"><x-icon name="check" /></span>
                            <div class="stage-body">
                                <div class="stage-title">Email content</div>
                                <div class="stage-desc">Message text read and normalised.</div>
                            </div>
                        </li>
                        <li class="stage is-done" data-stage="phrases">
                            <span class="stage-dot"><x-icon name="check" /></span>
                            <div class="stage-body">
                                <div class="stage-title">Suspicious phrases</div>
                                <div class="stage-desc" data-phrase-desc>
                                    {{ $detected->isEmpty() ? 'No flagged wording found.' : 'Flagged wording marked in the email.' }}
                                </div>
                            </div>
                        </li>
                        <li class="stage is-done" data-stage="manipulation">
                            <span class="stage-dot"><x-icon name="check" /></span>
                            <div class="stage-body">
                                <div class="stage-title">Manipulation</div>
                                <div class="stage-detail">
                                    @forelse ($detected as $technique => $hits)
                                        <span class="tq-chip tq-{{ $technique }}" data-reveal>{{ $techniqueMeta[$technique]['label'] ?? ucfirst($technique) }}</span>
                                    @empty
                                        <span class="chip" data-reveal>None detected</span>
                                    @endforelse
                                </div>
                            </div>
                        </li>
                        <li class="stage is-done" data-stage="intel">
                            <span class="stage-dot"><x-icon name="check" /></span>
                            <div class="stage-body">
                                <div class="stage-title">Threat intelligence</div>
                                <div class="stage-detail">
                                    @if ($linksChecked > 0)
                                        <span class="chip chip-mono" data-reveal>{{ $linksChecked }} {{ \Illuminate\Support\Str::plural('link', $linksChecked) }} checked</span>
                                        <span class="chip chip-mono" data-reveal>{{ $linksFlagged }} flagged</span>
                                    @else
                                        <span class="chip chip-mono" data-reveal>No link results</span>
                                    @endif
                                    @if (count($signals) > 0)
                                        <span class="chip chip-mono" data-reveal>{{ count($signals) }} structural {{ \Illuminate\Support\Str::plural('signal', count($signals)) }}</span>
                                    @endif
                                </div>
                            </div>
                        </li>
                        <li class="stage is-done" data-stage="score">
                            <span class="stage-dot"><x-icon name="check" /></span>
                            <div class="stage-body">
                                <div class="stage-title">Scoring</div>
                                <div class="stage-desc">Probability and sophistication rated 0.0&ndash;10.0.</div>
                            </div>
                        </li>
                    </ol>
                </div>

                <div class="assess-result">
                    @foreach ([
                        ['Phishing probability', $probScore, $probBand, $probSev, $isPhishing ? 'Phishing' : 'Legitimate', true, 'How likely it is phishing'],
                        ['Sophistication score', $sophScore, $sophBand, $sophSev, 'CVSS-style', false, 'How convincing the tactics are'],
                    ] as [$mLabel, $mValue, $mBand, $mSev, $mAside, $mPrimary, $mRaw])
                        <div class="cvss band-{{ $mBand }}" data-cvss="{{ number_format($mValue, 1, '.', '') }}" @if ($mPrimary) data-primary @endif>
                            <div class="assess-kicker">
                                <span>{{ $mLabel }}</span>
                                <span>{{ $mAside }}</span>
                            </div>
                            <div class="cvss-row">
                                <div class="score score-sm" aria-label="{{ $mLabel }} {{ number_format($mValue, 1) }} out of 10, {{ $mSev }}">
                                    <span class="score-value" data-cvss-value>{{ number_format($mValue, 1) }}</span>
                                    <span class="score-max">/ 10</span>
                                </div>
                                <div class="cvss-side">
                                    <div class="score-band" data-cvss-sev>{{ $mSev }}</div>
                                    <div class="cvss-raw">{{ $mRaw }}</div>
                                </div>
                            </div>
                            <div class="meter" data-meter aria-hidden="true">
                                @for ($i = 0; $i < 10; $i++)
                                    <span style="--f: {{ max(0, min(1, $mValue - $i)) }};"></span>
                                @endfor
                            </div>
                            <div class="meter-scale cvss-scale" aria-hidden="true">
                                <span style="left: 0;">0.0</span><span style="left: 40%;">Med</span><span style="left: 70%;">High</span><span style="left: 90%;">Crit</span><span style="right: 0; left: auto;">10</span>
                            </div>
                        </div>
                    @endforeach

                    <div class="assess-extra">
                        <div class="assess-block-title">Detected</div>
                        <div class="assess-detected">
                            @forelse ($detected as $technique => $hits)
                                <span class="tq-chip tq-{{ $technique }}">{{ $techniqueMeta[$technique]['label'] ?? ucfirst($technique) }}</span>
                            @empty
                                <span class="chip">No manipulation techniques</span>
                            @endforelse
                        </div>
                    </div>

                    <div class="assess-verdict assess-extra">
                        <x-icon :name="$isPhishing ? 'shield-alert' : 'shield-check'" />
                        <span>Model classification: <strong>{{ $isPhishing ? 'Phishing' : 'Legitimate' }}</strong></span>
                    </div>

                    <div class="assess-actions">
                        <a href="#report" class="btn btn-primary btn-label-caps">
                            View full report
                            <x-icon name="arrow-right" class="icon-trail" />
                        </a>
                        <a href="{{ route('home') }}#scanner" class="btn btn-secondary btn-label-caps">
                            <x-icon name="refresh" />
                            Scan another email
                        </a>
                    </div>
                </div>
            </div>
        </div>
    </div>
</div>

{{-- ======================================================================
     Full report
     ====================================================================== --}}
<div class="report" id="report">

    @php
        // Section numbers: Guidance and Email file appear only when there is something to show.
        $sectionNo = 2 + ((!empty($tips) || !empty($checklist)) ? 1 : 0);
        $emlNo = $eml ? sprintf('%02d', ++$sectionNo) : null;
        $intelNo = sprintf('%02d', ++$sectionNo);
        $modelNo = sprintf('%02d', ++$sectionNo);

        $emlSerious = [];
        if ($eml) {
            foreach ($eml['findings'] ?? [] as $f) {
                if (($f['severity'] ?? '') === 'high') $emlSerious[] = $f['text'];
            }
            foreach ($eml['attachments'] ?? [] as $a) {
                foreach ($a['flags'] ?? [] as $f) {
                    if (($f['severity'] ?? '') === 'high') $emlSerious[] = $a['filename'] . ': ' . $f['text'];
                }
            }
            $emlSerious = array_values(array_unique($emlSerious));
        }

        // Links that pose as a brand or that VirusTotal flags are serious
        // whatever the words say, wherever the link was found: the text, a
        // QR code or a PDF attachment.
        $linkSerious = [];
        foreach ($intel['links'] ?? [] as $link) {
            $where = !empty($link['via_qr']) ? ' (in a QR code)' : (!empty($link['via_pdf']) ? ' (inside ' . $link['via_pdf'] . ')' : '');
            if ($link['lookalike_of'] ?? null) {
                $linkSerious[] = "A link{$where} goes to {$link['host']}, which imitates {$link['lookalike_of']}.";
            } elseif (in_array($link['virustotal']['status'] ?? null, ['malicious', 'suspicious'], true)) {
                $linkSerious[] = "A link{$where} goes to {$link['host']}, which VirusTotal flags as {$link['virustotal']['status']}.";
            }
        }
        $serious = array_values(array_unique(array_merge($emlSerious, $linkSerious)));

        // The warning to share on WhatsApp, in Malay and English.
        $shareFacts = \App\Support\ShareMessage::facts(
            $isPhishing, (float) $probScore, $probSev, $emailText,
            $detected->keys()->all(), $intel, $eml, $serious, $urlResults,
        );
        $shareMs = \App\Support\ShareMessage::build($shareFacts, 'ms');
        $shareEn = \App\Support\ShareMessage::build($shareFacts, 'en');
        $shareWarning = $shareFacts['phishing'] || $shareFacts['suspicious'];
    @endphp

    {{-- The text model reads words only. When the links or the file show
         danger (a lookalike domain, an attachment, a failed sender check, a
         picture-only email), say so above everything, especially when the
         words alone looked harmless. --}}
    @if ($serious)
        <div class="eml-alert {{ $isPhishing ? '' : 'is-override' }}" role="alert">
            <x-icon name="shield-alert" />
            <div>
                <strong>
                    @if ($isPhishing)
                        {{ count($serious) }} serious warning sign{{ count($serious) === 1 ? '' : 's' }} back this up.
                    @else
                        The words look harmless, but PanshengGuard found {{ count($serious) }} serious warning sign{{ count($serious) === 1 ? '' : 's' }}. Treat this email as dangerous.
                    @endif
                </strong>
                <ul>
                    @foreach (array_slice($serious, 0, 4) as $warning)
                        <li>{{ $warning }}</li>
                    @endforeach
                </ul>
                <a href="{{ $emlSerious ? '#email-file' : '#threat-intel' }}">See the details</a>
            </div>
        </div>
    @endif

    {{-- A warning worth passing on goes first, before the long report. --}}
    @if ($shareWarning)
        @include('partials.share-panel')
    @endif

    {{-- Detected techniques --}}
    <section class="report-section reveal">
        <div class="report-aside">
            <div class="eyebrow">01 &middot; Techniques</div>
            <h2>Detected techniques</h2>
            <p>Manipulation tactics found in the wording, with the exact terms that matched.</p>
        </div>
        <div class="report-content">
            @if ($detected->isNotEmpty())
                <div class="tq-grid">
                    @foreach ($detected as $technique => $hits)
                        <article class="tq-card tq-{{ $technique }}">
                            <div class="tq-card-head">
                                <span class="tq-chip tq-{{ $technique }}">{{ $techniqueMeta[$technique]['label'] ?? ucfirst($technique) }}</span>
                                <span class="tq-card-count">{{ count($hits) }} {{ \Illuminate\Support\Str::plural('match', count($hits)) }}</span>
                            </div>
                            <p>{{ $tipsByTechnique[$technique]['warning'] ?? ($techniqueMeta[$technique]['desc'] ?? '') }}</p>
                            <div class="tags">
                                @foreach ($hits as $hit)
                                    <span class="tag">{{ $hit }}</span>
                                @endforeach
                            </div>
                        </article>
                    @endforeach
                </div>
            @else
                <div class="empty-line">
                    <x-icon name="check-circle" />
                    No manipulation techniques were detected in this email.
                </div>
            @endif
        </div>
    </section>

    {{-- Explanation --}}
    <section class="report-section reveal">
        <div class="report-aside">
            <div class="eyebrow">02 &middot; Explanation</div>
            <h2>Why this assessment</h2>
            <p>Structural red flags found in the links, the sender and what the message asks for.</p>
        </div>
        <div class="report-content">
            @if (!empty($signals))
                <ul class="signal-list">
                    @foreach ($signals as $signal)
                        <li><x-icon name="alert-triangle" /><span>{{ $signal }}</span></li>
                    @endforeach
                </ul>
            @else
                <div class="empty-line">
                    <x-icon name="check-circle" />
                    No structural red flags &mdash; no disguised links, no credential request, no sender mismatch.
                </div>
            @endif

            @if (!is_null($linkTrusted))
                <div class="trust-note {{ $linkTrusted ? 'is-trusted' : '' }}">
                    <x-icon :name="$linkTrusted ? 'shield-check' : 'help-circle'" />
                    <span>
                        @if ($linkTrusted)
                            Every link points at a domain on the known-good list.
                        @else
                            At least one link points outside the known-good list.
                        @endif
                    </span>
                </div>
            @endif
        </div>
    </section>

    @if (!empty($tips) || !empty($checklist))
        <section class="report-section reveal">
            <div class="report-aside">
                <div class="eyebrow">03 &middot; Guidance</div>
                <h2>What to do</h2>
                <p>What each tactic is trying to make you do, and how to respond safely.</p>
            </div>
            <div class="report-content">
                @if (!empty($tips))
                    <div class="advice-list">
                        @foreach ($tips as $tip)
                            <div class="advice tq-{{ $tip['technique'] }}">
                                <span class="advice-rail"></span>
                                <div>
                                    <div class="advice-title">{{ $techniqueMeta[$tip['technique']]['label'] ?? ucfirst($tip['technique']) }}</div>
                                    <p>{{ $tip['warning'] }}</p>
                                    <p class="advice-do">{{ $tip['advice'] }}</p>
                                </div>
                            </div>
                        @endforeach
                    </div>
                @endif

                @if (!empty($checklist))
                    <h3 style="margin: {{ !empty($tips) ? '32px' : '0' }} 0 8px;">Safety checklist</h3>
                    <ul class="checklist">
                        @foreach ($checklist as $item)
                            <li><span>{{ $item }}</span></li>
                        @endforeach
                    </ul>
                @endif
            </div>
        </section>
    @endif

    {{-- Email file: sender, attachments, pictures --}}
    @if ($eml)
        @php
            $fileSize = function (int $bytes) {
                if ($bytes < 1024) return $bytes . ' B';
                if ($bytes < 1048576) return number_format($bytes / 1024, 1) . ' KB';
                return number_format($bytes / 1048576, 1) . ' MB';
            };
            $authClass = fn (?string $v) => match (true) {
                $v === 'pass' => 'is-ok',
                in_array($v, ['fail', 'softfail', 'permerror'], true) => 'is-bad',
                $v === null => 'is-none',
                default => 'is-warn',
            };
            $attachments = $eml['attachments'] ?? [];
        @endphp
        <section class="report-section reveal" id="email-file">
            <div class="report-aside">
                <div class="eyebrow">{{ $emlNo }} &middot; Email file</div>
                <h2>Sender, attachments and pictures</h2>
                <p>What only the original email file shows: who really sent it, what is attached, and what its pictures contain. Attachments are never opened.</p>
            </div>
            <div class="report-content">
                <div class="intel-links-head">Sender checks</div>
                <div class="eml-auth">
                    @foreach (['spf' => 'SPF', 'dkim' => 'DKIM', 'dmarc' => 'DMARC'] as $key => $name)
                        @php $value = $eml['auth'][$key] ?? null; @endphp
                        <div class="eml-auth-item {{ $authClass($value) }}">
                            <span class="k">{{ $name }}</span>
                            <span class="v">{{ $value ? strtoupper($value) : 'Not recorded' }}</span>
                        </div>
                    @endforeach
                </div>
                <dl class="eml-facts">
                    <div><dt>From</dt><dd>{{ $eml['from_name'] ?: '—' }}{!! $eml['from_domain'] ? ' &middot; <code>' . e($eml['from_domain']) . '</code>' : '' !!}</dd></div>
                    @if ($eml['reply_to_domain'])
                        <div><dt>Replies go to</dt><dd><code>{{ $eml['reply_to_domain'] }}</code></dd></div>
                    @endif
                    @if ($eml['return_path_domain'])
                        <div><dt>Sent by server for</dt><dd><code>{{ $eml['return_path_domain'] }}</code></dd></div>
                    @endif
                    @if ($eml['origin_ip'])
                        <div><dt>Sending IP</dt><dd><code>{{ $eml['origin_ip'] }}</code> &middot; {{ $eml['received_hops'] }} server hop{{ $eml['received_hops'] === 1 ? '' : 's' }}</dd></div>
                    @endif
                </dl>

                @foreach ($eml['findings'] ?? [] as $finding)
                    <div class="eml-finding is-{{ $finding['severity'] }}">
                        <x-icon :name="$finding['severity'] === 'info' ? 'info' : 'alert-triangle'" />
                        <span>{{ $finding['text'] }}</span>
                    </div>
                @endforeach

                <div class="intel-links-head" style="margin-top: 28px;">Attachments</div>
                @forelse ($attachments as $attachment)
                    @php
                        $high = collect($attachment['flags'])->contains('severity', 'high');
                        $vt = $attachment['virustotal'];
                        [$vtClass, $vtText] = match ($vt['status'] ?? null) {
                            'malicious' => ['intel-malicious', "Malicious: {$vt['malicious']}/{$vt['total']} VirusTotal engines"],
                            'suspicious' => ['intel-suspicious', "Suspicious: {$vt['suspicious']}/{$vt['total']} VirusTotal engines"],
                            'clean' => ['intel-clean', "Clean: 0/{$vt['total']} VirusTotal engines"],
                            'unknown' => ['intel-error', 'Never seen by VirusTotal'],
                            'error' => ['intel-error', 'VirusTotal could not check it'],
                            default => ['intel-error', $attachment['is_image'] ? 'Picture: checked for QR codes' : 'Not checked with VirusTotal'],
                        };
                    @endphp
                    <div class="eml-attachment {{ $high || in_array($vt['status'] ?? null, ['malicious', 'suspicious'], true) ? 'is-bad' : '' }}">
                        <div class="eml-att-head">
                            <x-icon :name="$attachment['is_image'] ? 'image' : 'file-text'" />
                            <span class="eml-att-name">{{ $attachment['filename'] }}</span>
                            <span class="intel-status {{ $vtClass }}">{{ $vtText }}</span>
                        </div>
                        <div class="eml-att-meta">
                            {{ $attachment['content_type'] }} &middot; {{ $fileSize($attachment['size']) }}{{ $attachment['inline'] ? ' · shown inside the email' : '' }}
                        </div>
                        @foreach ($attachment['flags'] as $flag)
                            <div class="eml-att-flag is-{{ $flag['severity'] }}">{{ $flag['text'] }}</div>
                        @endforeach
                        @if (!empty($attachment['pdf_links']))
                            <div class="eml-att-links">
                                Links inside the PDF:
                                @foreach ($attachment['pdf_links'] as $host)
                                    <code>{{ $host }}</code>
                                @endforeach
                                <span>Checked under Threat intelligence.</span>
                            </div>
                        @endif
                        @if ($attachment['sha256'])
                            <div class="eml-att-hash" title="SHA-256 fingerprint of the attachment">SHA-256 {{ $attachment['sha256'] }}</div>
                        @endif
                    </div>
                @empty
                    <div class="empty-line">
                        <x-icon name="check-circle" />
                        This email has no attachments.
                    </div>
                @endforelse

                <div class="intel-links-head" style="margin-top: 28px;">Pictures and QR codes</div>
                <p class="intel-note" style="margin-top: 0;">
                    {{ $eml['images'] }} picture{{ $eml['images'] === 1 ? '' : 's' }} in the file{{ $eml['remote_images'] ? ', plus ' . $eml['remote_images'] . ' loaded from the internet, which PanshengGuard did not open' : '' }}.
                    {{ $eml['body_words'] }} readable word{{ $eml['body_words'] === 1 ? '' : 's' }} of text.
                </p>
                @forelse ($eml['qr_codes'] ?? [] as $qr)
                    <div class="eml-finding {{ $qr['kind'] === 'text' ? 'is-info' : 'is-medium' }}">
                        <x-icon name="scan" />
                        <span>
                            QR code in <b>{{ $qr['source'] }}</b>:
                            @if ($qr['kind'] === 'link' && $qr['host'])
                                leads to <code>{{ $qr['host'] }}</code>. It is checked with the other links under Threat intelligence.
                            @elseif ($qr['kind'] === 'payment')
                                a payment QR code (DuitNow or similar). Pay only through your bank&rsquo;s own app.
                            @else
                                contains text, not a link.
                            @endif
                        </span>
                    </div>
                @empty
                    <p class="intel-note" style="margin-top: 8px;">No QR codes found in the pictures.</p>
                @endforelse
            </div>
        </section>
    @endif

    {{-- Threat intelligence --}}
    @php
        $intelDay = fn ($dt) => $dt ? $dt->copy()->setTimezone(config('app.display_timezone', 'UTC'))->format('d M Y') : '';
    @endphp
    <section class="report-section reveal" id="threat-intel">
        <div class="report-aside">
            <div class="eyebrow">{{ $intelNo }} &middot; Intelligence</div>
            <h2>Threat intelligence</h2>
            <p>Whether PanshengGuard has seen this email before, the brands it uses, and every domain it links to.</p>
        </div>
        <div class="report-content">
            @if ($intel)
                <div class="intel-cards">
                    @php $seen = $intel['campaign']; @endphp
                    <div class="intel-card {{ $seen ? ($seen['phishing'] > 0 ? 'is-bad' : '') : 'is-quiet' }}">
                        <x-icon name="radar" />
                        <div>
                            <div class="intel-card-k">Seen on PanshengGuard</div>
                            @if ($seen)
                                <p>
                                    <b>Reported {{ $seen['reports'] }} times</b>
                                    by {{ $seen['reporters'] === 1 ? 'one person' : $seen['reporters'] . ' different people' }}
                                    since {{ $intelDay($seen['first_seen']) }}.
                                    {{ $seen['phishing'] }} of those {{ $seen['phishing'] === 1 ? 'report was' : 'reports were' }} classified phishing.
                                    @if ($seen['active'])
                                        <span class="intel-tag">Active campaign</span>
                                    @endif
                                </p>
                            @else
                                <p>No one else has reported an email like this yet.</p>
                            @endif
                        </div>
                    </div>

                    @foreach ($intel['brands'] as $brand)
                        <div class="intel-card {{ $brand['lookalikes'] ? 'is-bad' : '' }}">
                            <x-icon :name="$brand['lookalikes'] ? 'shield-x' : 'flag'" />
                            <div>
                                <div class="intel-card-k">Uses the name {{ $brand['name'] }}</div>
                                @if ($brand['lookalikes'])
                                    <p>
                                        It links to <code>{{ implode(', ', $brand['lookalikes']) }}</code>, which imitates {{ $brand['name'] }}
                                        but is not its real domain{!! $brand['official'] ? ' (<code>' . e($brand['official']) . '</code>)' : '' !!}.
                                    </p>
                                @else
                                    <p>
                                        If you need to act on it, open {{ $brand['name'] }}&rsquo;s official app, or type
                                        {!! $brand['official'] ? '<code>' . e($brand['official']) . '</code>' : 'its address' !!} yourself, instead of using a link in the email.
                                    </p>
                                @endif
                            </div>
                        </div>
                    @endforeach
                </div>

                <div class="intel-links-head">Links in this email</div>
            @endif

            @if ($intel && !$intel['has_links'])
                <div class="empty-line">
                    <x-icon name="check-circle" />
                    This email contains no links.
                </div>
            @elseif ($intel && $intel['links'])
                @if (!empty($urlResults))
                    <div class="intel-summary">
                        <div><div class="k">Links checked</div><div class="v">{{ $linksChecked }}</div></div>
                        <div><div class="k">Flagged</div><div class="v" style="color: {{ $linksFlagged > 0 ? 'var(--risk-vhigh)' : 'inherit' }}">{{ $linksFlagged }}</div></div>
                        <div><div class="k">Clean</div><div class="v">{{ $linksClean }}</div></div>
                    </div>
                @endif

                @foreach ($intel['links'] as $link)
                    @php
                        $vt = $link['virustotal'];
                        [$statusIcon, $statusClass, $statusLabel, $statusDetail] = match (true) {
                            ($vt['status'] ?? null) === 'malicious'  => ['shield-x', 'intel-malicious', 'Malicious', "{$vt['malicious']}/{$vt['total']} VirusTotal engines"],
                            ($vt['status'] ?? null) === 'suspicious' => ['alert-triangle', 'intel-suspicious', 'Suspicious', "{$vt['suspicious']}/{$vt['total']} VirusTotal engines"],
                            $link['lookalike_of'] !== null           => ['shield-x', 'intel-malicious', 'Lookalike', 'Imitates ' . $link['lookalike_of']],
                            ($vt['status'] ?? null) === 'clean'      => ['check-circle', 'intel-clean', 'Clean', "0/{$vt['total']} VirusTotal engines"],
                            $link['trusted'] === true                => ['check-circle', 'intel-clean', 'Known', 'On the trusted list'],
                            $link['trusted'] === false               => ['help-circle', 'intel-error', 'Unknown', $vt ? 'VirusTotal could not check it' : 'Not on the trusted list'],
                            default                                  => ['help-circle', 'intel-error', 'Unchecked', $vt ? 'VirusTotal could not check it' : 'Not checked'],
                        };
                    @endphp
                    <div class="intel-row">
                        <span class="intel-status {{ $statusClass }}"><x-icon :name="$statusIcon" /> {{ $statusLabel }}</span>
                        <span class="intel-url" title="{{ $link['host'] }}">{{ $link['host'] }}</span>
                        <span class="intel-engines">{{ !empty($link['via_qr']) ? 'From a QR code · ' : (!empty($link['via_pdf']) ? 'Inside ' . $link['via_pdf'] . ' · ' : '') }}{{ $statusDetail }}</span>
                    </div>
                @endforeach

                @if (!$intel['vt_checked'])
                    <p class="intel-note">
                        These domains were not checked with VirusTotal:
                        {{ $intel['channel'] === 'extension'
                            ? 'the Gmail extension skips it to stay within the free limit of four checks a minute.'
                            : 'link checking was off for this analysis.' }}
                    </p>
                @endif
            @elseif (empty($urlResults))
                <div class="empty-line neutral">
                    <x-icon name="globe" />
                    {{ $linkTrusted === null ? 'This email contains no links.' : 'Links were found but not checked with VirusTotal for this analysis.' }}
                </div>
            @else
                <div class="intel-summary">
                    <div><div class="k">Links checked</div><div class="v">{{ $linksChecked }}</div></div>
                    <div><div class="k">Flagged</div><div class="v" style="color: {{ $linksFlagged > 0 ? 'var(--risk-vhigh)' : 'inherit' }}">{{ $linksFlagged }}</div></div>
                    <div><div class="k">Clean</div><div class="v">{{ $linksClean }}</div></div>
                </div>

                @foreach ($urlResults as $url)
                    @php
                        [$statusIcon, $statusClass, $statusLabel, $statusDetail] = match ($url['status']) {
                            'malicious'  => ['shield-x',       'intel-malicious',  'Malicious',   "{$url['malicious']}/{$url['total']} engines"],
                            'suspicious' => ['alert-triangle', 'intel-suspicious', 'Suspicious',  "{$url['suspicious']}/{$url['total']} engines"],
                            'clean'      => ['check-circle',   'intel-clean',      'Clean',       "0/{$url['total']} engines"],
                            default      => ['help-circle',    'intel-error',      'Not scanned', 'Could not be checked'],
                        };
                    @endphp
                    <div class="intel-row">
                        <span class="intel-status {{ $statusClass }}"><x-icon :name="$statusIcon" /> {{ $statusLabel }}</span>
                        <span class="intel-url" title="{{ $url['url'] }}">{{ $url['url'] }}</span>
                        <span class="intel-engines">{{ $statusDetail }}</span>
                    </div>
                @endforeach
            @endif
        </div>
    </section>

    {{-- Model details --}}
    <section class="report-section reveal">
        <div class="report-aside">
            <div class="eyebrow">{{ $modelNo }} &middot; Model</div>
            <h2>Model details</h2>
            <p>The outputs behind the scores, all on the same CVSS-style 0.0&ndash;10.0 scale.</p>
        </div>
        <div class="report-content">
            <dl class="kv">
                <div><dt>Probability score</dt><dd>{{ number_format($probScore, 1) }} / 10 &middot; {{ $probSev }}</dd></div>
                <div><dt>Sophistication score</dt><dd>{{ number_format($sophScore, 1) }} / 10 &middot; {{ $sophSev }}</dd></div>
                <div><dt>Classification</dt><dd>{{ $isPhishing ? 'Phishing' : 'Legitimate' }}</dd></div>
                <div><dt>Service risk label</dt><dd>{{ $risk }}</dd></div>
            </dl>

            @if (!empty($cleanTokens))
                {{-- Collapsed by default: the honest answer to "what did the
                     classifier actually read?" --}}
                <details class="disclosure">
                    <summary>
                        <x-icon name="chevron-right" class="chev" />
                        What the model actually read
                    </summary>
                    <div class="disclosure-body">
                        <p>
                            Your email after cleaning &mdash; lowercased, stopwords and punctuation removed,
                            each word reduced to its base form. This is the text that became the classifier&rsquo;s input.
                        </p>
                        <code class="token-block">{{ $cleanTokens }}</code>
                    </div>
                </details>
            @endif
        </div>
    </section>

    @unless ($shareWarning)
        @include('partials.share-panel')
    @endunless

    <div class="report-actions">
        <a href="{{ route('home') }}#scanner" class="btn btn-primary btn-label-caps">
            <x-icon name="scan" />
            Scan another email
        </a>
        <div class="btn-row">
            @if ($evidenceReportUrl)
                {{-- POST: each export is a custody event. data-no-busy because the
                     response is a download and the page does not reload. --}}
                <form method="POST" action="{{ $evidenceReportUrl }}" data-no-busy style="margin: 0;">
                    @csrf
                    <button type="submit" class="btn btn-secondary">
                        <x-icon name="download" />
                        Evidence report (PDF)
                    </button>
                </form>
            @endif
            @if ($savedReportUrl)
                <a href="{{ $savedReportUrl }}" class="btn btn-secondary">
                    Open saved report
                    <x-icon name="arrow-right" class="icon-trail" />
                </a>
            @endif
            @auth
                <a href="{{ route('history') }}" class="btn btn-ghost">Analysis history</a>
            @endauth
        </div>
    </div>
</div>

@push('scripts')
    <script src="{{ asset('js/share.js') }}?v=1" defer></script>
@endpush
