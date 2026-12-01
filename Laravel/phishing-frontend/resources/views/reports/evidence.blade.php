{{--
    Chain-of-custody evidence report, rendered to PDF by dompdf
    (EvidenceReportController::download).

    dompdf supports a subset of CSS 2.1: tables instead of flex/grid, no CSS
    variables, images as data URIs. Fonts: DejaVu Sans ships with dompdf and
    covers Malay and most other scripts.
--}}
@php
    use App\Models\CustodyEvent;

    $local = fn ($dt) => $dt ? $dt->copy()->setTimezone($tz)->format('d M Y, H:i:s') . ' (UTC' . $dt->copy()->setTimezone($tz)->format('P') . ')' : '—';
    $utc = fn ($dt) => $dt ? $dt->copy()->utc()->format('Y-m-d\TH:i:s\Z') : '—';

    $severity = fn (float $v) => match (true) {
        $v <= 0.0 => 'None',
        $v < 4.0  => 'Low',
        $v < 7.0  => 'Medium',
        $v < 9.0  => 'High',
        default   => 'Critical',
    };
    $probScore = round(((float) $scan->probability) * 100) / 10;
    $sophScore = round((float) $scan->sophistication_score) / 10;
    $isPhishing = $scan->label === 'PHISHING';

    $techniqueNames = [
        'urgency' => 'Urgency', 'authority' => 'False authority',
        'fear' => 'Fear', 'scarcity' => 'Scarcity',
    ];
    $detected = collect($scan->techniques ?? [])->filter(fn ($hits) => is_array($hits) && count($hits) > 0);
    $urls = $scan->url_results ?? [];
    $signals = $scan->signals ?? [];

    $sourceNames = ['web' => 'Pasted on the PanshengGuard website', 'extension' => 'PanshengGuard Gmail extension', 'eml' => 'Original email file (.eml) uploaded to PanshengGuard'];
    $intact = $verification['intact'];
@endphp
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>Evidence Report {{ $scan->caseNumber() }}</title>
<style>
    @page { margin: 22mm 16mm 20mm 16mm; }
    body { font-family: 'DejaVu Sans', sans-serif; font-size: 9pt; color: #1f2937; line-height: 1.45; }
    h1 { font-size: 15pt; margin: 0; color: #0f172a; }
    h2 { font-size: 10.5pt; margin: 16px 0 6px; padding: 5px 8px; background: #1D4ED8; color: #fff; }
    .muted { color: #6b7280; }
    .mono { font-family: 'DejaVu Sans Mono', monospace; font-size: 8pt; word-wrap: break-word; }
    .small { font-size: 7.5pt; }

    header { position: fixed; top: -16mm; left: 0; right: 0; height: 10mm; border-bottom: 1px solid #d1d5db; font-size: 7.5pt; color: #6b7280; }
    footer { position: fixed; bottom: -14mm; left: 0; right: 0; height: 9mm; border-top: 1px solid #d1d5db; font-size: 7.5pt; color: #6b7280; }
    .pagenum:before { content: counter(page); }

    table { width: 100%; border-collapse: collapse; }
    table.kv td { border: 1px solid #d1d5db; padding: 4px 7px; vertical-align: top; }
    table.kv td.k { width: 30%; background: #f3f4f6; font-weight: bold; }
    table.grid th { background: #e5e7eb; text-align: left; padding: 4px 6px; border: 1px solid #d1d5db; font-size: 8pt; }
    table.grid td { padding: 4px 6px; border: 1px solid #d1d5db; vertical-align: top; font-size: 8pt; }

    .verdict { padding: 8px 10px; border: 2px solid; margin-top: 4px; }
    .verdict-phish { border-color: #b91c1c; background: #fef2f2; color: #7f1d1d; }
    .verdict-legit { border-color: #15803d; background: #f0fdf4; color: #14532d; }
    .verdict b { font-size: 12pt; }

    .ok { color: #15803d; font-weight: bold; }
    .bad { color: #b91c1c; font-weight: bold; }
    .excerpt { border: 1px dashed #9ca3af; padding: 6px 8px; background: #f9fafb; font-size: 8pt; white-space: pre-wrap; }
    .sign td { padding: 18px 6px 4px; border-bottom: 1px solid #6b7280; }
    .sign td.gap { border: none; width: 6%; }
    .sign-label td { padding: 2px 6px; font-size: 7.5pt; color: #6b7280; border: none; }
    .keep { page-break-inside: avoid; }
</style>
</head>
<body>

<header>
    <table><tr>
        <td>PanshengGuard &middot; Digital Evidence Report</td>
        <td style="text-align:right;">Case {{ $scan->caseNumber() }} &middot; Export #{{ $export->sequence }}</td>
    </tr></table>
</header>

<footer>
    <table><tr>
        <td>Generated {{ $local($export->occurred_at) }} &middot; Verify at {{ $verifyUrl }}</td>
        <td style="text-align:right; width: 18%;">Page <span class="pagenum"></span></td>
    </tr></table>
</footer>

{{-- ===== Title block ===== --}}
<table>
    <tr>
        <td style="width: 52px; vertical-align: top;"><img src="{{ $logo }}" style="width: 44px; height: 44px;" alt=""></td>
        <td style="vertical-align: top; padding-left: 6px;">
            <div class="muted small" style="letter-spacing: 1px;">PANSHENGGUARD &middot; EMAIL THREAT ANALYSIS</div>
            <h1>Digital Evidence Report</h1>
            <div>Suspected phishing email &mdash; chain of custody record</div>
            <div style="margin-top: 6px;">
                <b>Case No.</b> {{ $scan->caseNumber() }}
                &nbsp;&middot;&nbsp; <b>Integrity:</b>
                @if ($intact)
                    <span class="ok">VERIFIED &#10003;</span>
                @else
                    <span class="bad">CHECK FAILED</span>
                @endif
            </div>
        </td>
        <td style="width: 118px; text-align: center; vertical-align: top;">
            <img src="{{ $qr }}" style="width: 112px; height: 112px;" alt="">
            <div class="small muted">Scan to verify</div>
        </td>
    </tr>
</table>

{{-- ===== 1. Case information ===== --}}
<h2>1. Case information</h2>
<table class="kv">
    <tr><td class="k">Case number</td><td>{{ $scan->caseNumber() }}</td></tr>
    <tr><td class="k">Analyst / requested by</td><td>{{ $user->name }} &lt;{{ $user->email }}&gt;</td></tr>
    <tr><td class="k">Evidence acquired</td><td>{{ $local($scan->created_at) }}<br><span class="muted small">{{ $utc($scan->created_at) }}</span></td></tr>
    <tr><td class="k">Report generated</td><td>{{ $local($export->occurred_at) }}<br><span class="muted small">{{ $utc($export->occurred_at) }} &middot; custody entry #{{ $export->sequence }}</span></td></tr>
    <tr><td class="k">Acquisition method</td><td>{{ $sourceNames[$scan->evidence_source] ?? 'Not recorded (scan predates evidence capture)' }}</td></tr>
    <tr><td class="k">Tool</td><td>PanshengGuard detection engine (TF-IDF + structural features, logistic regression) with VirusTotal URL reputation</td></tr>
</table>

{{-- ===== 2. Evidence item ===== --}}
<h2>2. Evidence item</h2>
<table class="kv">
    @php $isEml = $scan->evidence_source === 'eml'; $eml = $scan->eml_report; @endphp
    <tr><td class="k">Item</td><td>E-01 &middot; {{ $isEml ? 'Original email file (.eml)' : 'Email message text' }} (suspected phishing)</td></tr>
    <tr>
        <td class="k">SHA-256 (original)</td>
        <td>
            @if ($scan->evidence_sha256)
                <span class="mono">{{ $scan->evidence_sha256 }}</span>
            @else
                <span class="bad">Not recorded</span> <span class="muted">&mdash; this scan was made before evidence capture was added.</span>
            @endif
        </td>
    </tr>
    <tr><td class="k">Size</td><td>{{ $scan->evidence_bytes !== null ? number_format($scan->evidence_bytes) . ($isEml ? ' bytes (whole file)' : ' bytes (UTF-8)') : '—' }}</td></tr>
    <tr>
        <td class="k">Hash method</td>
        <td class="small">
            @if ($isEml)
                SHA-256 of the .eml file exactly as uploaded, byte for byte, including every attachment. Choose the original file on the verification page to recompute it in the browser.
            @else
                SHA-256 of the UTF-8 text as received, with line endings normalised to LF and leading/trailing whitespace removed. Paste the original into the verification page to recompute it in the browser.
            @endif
        </td>
    </tr>
    <tr>
        <td class="k">Retention</td>
        <td class="small">
            The full email{{ $isEml ? ' file and its attachments are' : ' is' }} <b>not</b> stored by PanshengGuard. Only the hash{{ $isEml ? 'es' : '' }} above{{ $isEml ? ' and below' : '' }} and the masked excerpt are kept. The person holding the original email is responsible for preserving it.
        </td>
    </tr>
    @if ($isEml && $eml)
        <tr>
            <td class="k">Sender authentication</td>
            <td>
                SPF <b>{{ strtoupper($eml['auth']['spf'] ?? 'not recorded') }}</b> &middot;
                DKIM <b>{{ strtoupper($eml['auth']['dkim'] ?? 'not recorded') }}</b> &middot;
                DMARC <b>{{ strtoupper($eml['auth']['dmarc'] ?? 'not recorded') }}</b>
                <br><span class="small muted">
                    From domain {{ $eml['from_domain'] ?? '—' }}{{ $eml['reply_to_domain'] ? ' · replies to ' . $eml['reply_to_domain'] : '' }}{{ $eml['origin_ip'] ? ' · sending IP ' . $eml['origin_ip'] : '' }}
                </span>
            </td>
        </tr>
    @endif
</table>
<div style="margin-top: 6px;" class="muted small">Stored excerpt (first 200 characters, personal data masked):</div>
<div class="excerpt">{{ $scan->email_snippet }}</div>

@if ($isEml && $eml && !empty($eml['attachments']))
    <div class="keep">
        <div style="margin-top: 8px; font-weight: bold;">Attachments inside the file (not opened, not stored)</div>
        <table class="grid">
            <tr><th style="width: 9%;">Item</th><th style="width: 27%;">Name and type</th><th>SHA-256</th><th style="width: 24%;">Findings</th></tr>
            @foreach ($eml['attachments'] as $i => $attachment)
                <tr>
                    <td>E-01.{{ $i + 1 }}</td>
                    <td>{{ $attachment['filename'] }}<br><span class="muted">{{ $attachment['content_type'] }} &middot; {{ number_format($attachment['size']) }} bytes</span></td>
                    <td class="mono">{{ $attachment['sha256'] ?? '—' }}</td>
                    <td>
                        @forelse ($attachment['flags'] as $flag)
                            <span class="{{ $flag['severity'] === 'high' ? 'bad' : '' }}">{{ $flag['text'] }}</span><br>
                        @empty
                            <span class="muted">No warning signs</span><br>
                        @endforelse
                        @if (!empty($attachment['pdf_links']))
                            Links inside: <span class="mono">{{ implode(', ', $attachment['pdf_links']) }}</span><br>
                        @endif
                        @if ($attachment['virustotal'])
                            <span class="muted">VirusTotal: {{ $attachment['virustotal']['status'] === 'unknown' ? 'never seen' : $attachment['virustotal']['status'] }}{{ $attachment['virustotal']['total'] ? ' (' . $attachment['virustotal']['malicious'] . '/' . $attachment['virustotal']['total'] . ')' : '' }}</span>
                        @endif
                    </td>
                </tr>
            @endforeach
        </table>
    </div>
@endif

{{-- ===== 3. Findings ===== --}}
<div class="keep">
<h2>3. Analysis findings</h2>
<div class="verdict {{ $isPhishing ? 'verdict-phish' : 'verdict-legit' }}">
    <b>{{ $isPhishing ? 'PHISHING' : 'LEGITIMATE' }}</b>
    &nbsp; Phishing probability {{ number_format($probScore, 1) }}/10 ({{ $severity($probScore) }})
    &nbsp;&middot;&nbsp; Sophistication {{ number_format($sophScore, 1) }}/10 ({{ $severity($sophScore) }})
    &nbsp;&middot;&nbsp; Model risk label: {{ $scan->risk }}
</div>

<table class="kv" style="margin-top: 8px;">
    <tr>
        <td class="k">Social-engineering techniques</td>
        <td>
            @forelse ($detected as $technique => $hits)
                <b>{{ $techniqueNames[$technique] ?? ucfirst($technique) }}</b>: <span class="muted">{{ implode(', ', array_slice($hits, 0, 8)) }}</span><br>
            @empty
                <span class="muted">None detected</span>
            @endforelse
        </td>
    </tr>
    <tr>
        <td class="k">Structural red flags</td>
        <td>
            @forelse ($signals as $signal)
                &bull; {{ $signal }}<br>
            @empty
                <span class="muted">None</span>
            @endforelse
        </td>
    </tr>
    <tr>
        <td class="k">Links to a known-good domain</td>
        <td>{{ $scan->link_trusted === null ? 'No links / not assessed' : ($scan->link_trusted ? 'Yes' : 'No') }}</td>
    </tr>
</table>
</div>

<div class="keep">
    <div style="margin-top: 8px; font-weight: bold;">Link reputation (VirusTotal)</div>
    @if (empty($urls))
        <div class="muted">No links were found, or link checking was turned off for this analysis.</div>
    @else
        <table class="grid">
            <tr><th style="width: 58%;">URL (query string removed)</th><th>Status</th><th>Engines</th></tr>
            @foreach ($urls as $u)
                <tr>
                    <td class="mono">{{ $u['url'] ?? '' }}</td>
                    <td>
                        @switch($u['status'] ?? '')
                            @case('malicious') <span class="bad">Malicious</span> @break
                            @case('suspicious') <span class="bad">Suspicious</span> @break
                            @case('clean') <span class="ok">Clean</span> @break
                            @default <span class="muted">Not scanned</span>
                        @endswitch
                    </td>
                    <td>
                        @if (($u['status'] ?? '') === 'error')
                            <span class="muted">Could not be checked</span>
                        @else
                            {{ ($u['malicious'] ?? 0) + ($u['suspicious'] ?? 0) }}/{{ $u['total'] ?? 0 }} flagged
                        @endif
                    </td>
                </tr>
            @endforeach
        </table>
    @endif
</div>

{{-- ===== 4. Chain of custody ===== --}}
<h2>4. Chain of custody log</h2>
<table class="grid">
    <tr>
        <th style="width: 4%;">#</th>
        <th style="width: 19%;">Date / time</th>
        <th style="width: 15%;">Action</th>
        <th style="width: 17%;">Handled by</th>
        <th>Details</th>
        <th style="width: 15%;">Entry hash</th>
    </tr>
    @foreach ($verification['events'] as $event)
        <tr>
            <td>{{ $event->sequence }}</td>
            <td>{{ $event->occurred_at->setTimezone($tz)->format('d M Y H:i:s') }}<br><span class="muted small">{{ $event->occurred_at->utc()->format('d M, H:i:s') }} UTC</span></td>
            <td>{{ $event->label() }}</td>
            <td>{{ $event->actor_label }}</td>
            <td>{{ $event->summary() }}</td>
            <td class="mono small">{{ substr($event->hash, 0, 16) }}&hellip;</td>
        </tr>
    @endforeach
</table>
<div class="muted small" style="margin-top: 4px;">
    Each entry's hash covers its own content and the hash of the entry before it; entry #1 is linked to the record seal.
    Changing or removing any entry breaks every hash after it.
</div>

{{-- ===== 5. Integrity ===== --}}
<div class="keep">
<h2>5. Integrity verification</h2>
<table class="kv">
    <tr>
        <td class="k">Record seal (SHA-256)</td>
        <td><span class="mono">{{ $scan->seal_sha256 }}</span><br>
            @if ($verification['seal_ok'])
                <span class="ok">&#10003; Recomputed seal matches &mdash; findings unchanged since {{ $local($scan->sealed_at) }}</span>
            @else
                <span class="bad">&#10007; Recomputed seal does not match &mdash; the stored findings were changed</span>
            @endif
        </td>
    </tr>
    <tr>
        <td class="k">Custody chain</td>
        <td>
            @if ($verification['chain_ok'])
                <span class="ok">&#10003; Intact &mdash; {{ $verification['events']->count() }} entries, all hashes recomputed</span>
            @else
                <span class="bad">&#10007; Broken at entry #{{ $verification['broken_at'] ?? '?' }}</span>
            @endif
        </td>
    </tr>
    <tr>
        <td class="k">This report</td>
        <td>Export entry #{{ $export->sequence }}, hash <span class="mono">{{ $export->hash }}</span></td>
    </tr>
    <tr>
        <td class="k">Verify online</td>
        <td>Scan the QR code on page 1, or open <span class="mono">{{ $verifyUrl }}</span>. The page recomputes every hash and confirms this report's export entry is still in the chain.</td>
    </tr>
    <tr>
        <td class="k">Standard</td>
        <td class="small">Prepared following the digital evidence handling principles of ISO/IEC 27037:2012 (identification, collection, acquisition and preservation). PanshengGuard is a final-year project prototype; this report is not certified for use as legal evidence.</td>
    </tr>
</table>
</div>

{{-- ===== 6. Declaration ===== --}}
<div class="keep">
<h2>6. Handover declaration</h2>
<div class="small">I confirm that the email described above was submitted for analysis by me and that this report has not been altered since it was generated.</div>
<table class="sign" style="margin-top: 6px;">
    <tr><td></td><td class="gap"></td><td></td><td class="gap"></td><td style="width: 22%;"></td></tr>
</table>
<table class="sign-label">
    <tr><td>Released by (name &amp; signature)</td><td style="width: 6%;"></td><td>Received by (name &amp; signature)</td><td style="width: 6%;"></td><td style="width: 22%;">Date &amp; time</td></tr>
</table>
</div>

</body>
</html>
