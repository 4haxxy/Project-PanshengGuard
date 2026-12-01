{{--
    One phishing campaign, from App\Services\ThreatIntel::analyse().
    Expects $campaign and $tz.
--}}
@php
    $day = fn ($dt) => $dt ? $dt->copy()->setTimezone($tz)->format('d M Y') : '—';
    $sourceNames = ['web' => 'Website', 'extension' => 'Extension', 'eml' => '.eml file'];
@endphp

<article class="campaign {{ $campaign['active'] ? 'is-active' : '' }}" id="{{ $campaign['key'] }}">
    <header class="campaign-head">
        <div style="min-width: 0;">
            <div class="campaign-meta">
                <span class="mono">{{ $campaign['key'] }}</span>
                &middot; first seen {{ $day($campaign['first_seen']) }}
                &middot; last seen {{ $day($campaign['last_seen']) }}
            </div>
            <h3>{{ $campaign['title'] }}</h3>
        </div>
        <div class="campaign-badges">
            @if ($campaign['active'])
                <span class="pill is-bad">Active</span>
            @else
                <span class="pill">Quiet</span>
            @endif
            @if ($campaign['mixed'])
                <span class="pill is-warn">Verdicts disagree</span>
            @endif
        </div>
    </header>

    <dl class="campaign-stats">
        <div>
            <dt>Reports</dt>
            <dd>{{ $campaign['reports'] }}</dd>
        </div>
        <div>
            <dt>Reporters</dt>
            <dd>{{ $campaign['reporters'] }} <small>{{ $campaign['users'] }} user{{ $campaign['users'] === 1 ? '' : 's' }} &middot; {{ $campaign['guests'] }} guest{{ $campaign['guests'] === 1 ? '' : 's' }}</small></dd>
        </div>
        <div>
            <dt>Verdicts</dt>
            <dd>
                <span class="ev-bad">{{ $campaign['phishing'] }}</span> phishing
                <small>{{ $campaign['legitimate'] }} legitimate</small>
            </dd>
        </div>
        <div>
            <dt>Avg. score</dt>
            <dd>{{ number_format($campaign['avg_score'], 1) }}<small>/ 10</small></dd>
        </div>
    </dl>

    <div class="campaign-tags">
        <div>
            <span class="k">Key words</span>
            <span class="chip-row">
                @foreach ($campaign['keywords'] as $word)
                    <span class="chip chip-mono">{{ $word }}</span>
                @endforeach
            </span>
        </div>
        @if ($campaign['brands'])
            <div>
                <span class="k">Brands</span>
                <span class="chip-row">
                    @foreach ($campaign['brands'] as $brand)
                        <span class="chip">{{ $brand }}</span>
                    @endforeach
                </span>
            </div>
        @endif
        @if ($campaign['lookalikes'] || $campaign['flagged_domains'])
            <div>
                <span class="k">Bad links</span>
                <span class="chip-row">
                    @foreach (array_unique(array_merge($campaign['lookalikes'], $campaign['flagged_domains'])) as $host)
                        <span class="chip chip-mono chip-bad" title="{{ in_array($host, $campaign['lookalikes'], true) ? 'Poses as a real brand' : 'Flagged by VirusTotal' }}">{{ $host }}</span>
                    @endforeach
                </span>
            </div>
        @endif
    </div>

    @if ($campaign['mixed'])
        <p class="campaign-warning">
            <x-icon name="alert-triangle" />
            <span>The model did not give every report the same verdict. Near-identical wording with different verdicts deserves a manual review: it can be a borderline email, or an attempt to slip past the model.</span>
        </p>
    @endif

    <details class="campaign-cases">
        <summary>Show the {{ $campaign['reports'] }} cases</summary>
        <div class="admin-table-wrap">
            <table class="admin-table stack">
                <thead><tr><th>Case</th><th>Analysed</th><th>Reported by</th><th>Channel</th><th>Verdict</th></tr></thead>
                <tbody>
                    @foreach ($campaign['scans']->sortByDesc('id') as $scan)
                        <tr>
                            <td class="primary"><a class="case-link" href="{{ route('admin.scans.show', $scan) }}">{{ $scan->caseNumber() }}</a></td>
                            <td class="nowrap" data-label="Analysed">{{ $scan->created_at->copy()->setTimezone($tz)->format('d M Y, g:i A') }}</td>
                            <td data-label="Reported by">{{ $scan->user?->name ?? ($scan->user_id ? 'Deleted account' : 'Guest') }}</td>
                            <td class="nowrap" data-label="Channel">{{ $sourceNames[$scan->evidence_source] ?? '—' }}</td>
                            <td class="nowrap" data-label="Verdict"><x-risk-badge :probability="$scan->probability" style="height: 22px; font-size: 0.62rem;" /> <span class="sub">{{ $scan->label }}</span></td>
                        </tr>
                    @endforeach
                </tbody>
            </table>
        </div>
    </details>
</article>
