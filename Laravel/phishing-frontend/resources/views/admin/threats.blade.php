@extends('admin.layout')

@section('title', 'Threat intelligence — Admin — PanshengGuard')
@section('admin-heading', 'Threat intelligence')
@section('admin-lead', 'Phishing campaigns and the brands they pretend to be, found by comparing every analysis on PanshengGuard. Built from the masked excerpts, word lists and link results already stored: nothing extra is collected.')

@php
    $day = fn ($dt) => $dt ? $dt->copy()->setTimezone($tz)->format('d M Y') : '—';
    $campaignList = collect($campaigns);
    $impersonated = collect($brands)->where('phishing', '>', 0)->values();
    $maxCategory = max(1, ...array_values($categories ?: [0]));
@endphp

@section('admin-content')
    <div class="stats reveal">
        <div class="stat">
            <div class="stat-k">Active campaigns</div>
            <div class="stat-v is-danger">{{ $campaignList->where('active', true)->count() }}</div>
            <div class="stat-note">{{ $campaignList->count() }} in total &middot; active means seen in the last {{ $activeDays }} days</div>
        </div>
        <div class="stat">
            <div class="stat-k">Campaign reports</div>
            <div class="stat-v">{{ $campaignList->sum('reports') }}</div>
            <div class="stat-note">{{ $campaignList->where('mixed', true)->count() }} campaign(s) with verdicts that disagree</div>
        </div>
        <div class="stat">
            <div class="stat-k">Brands impersonated</div>
            <div class="stat-v">{{ $impersonated->count() }}</div>
            <div class="stat-note">{{ $impersonated->isNotEmpty() ? 'Most often: ' . $impersonated->first()['name'] : 'None yet' }}</div>
        </div>
        <div class="stat">
            <div class="stat-k">Lookalike domains</div>
            <div class="stat-v">{{ count($lookalikes) }}</div>
            <div class="stat-note">Links that pose as a real brand</div>
        </div>
    </div>

    <section class="admin-section" id="campaigns">
        <div class="admin-section-head">
            <div>
                <h2>Campaigns</h2>
                <p>
                    The same phishing email reported more than once. Reports are grouped when their wording is at least
                    {{ round($similarity * 100) }}% similar (TF-IDF cosine similarity of the words the model read), and a group
                    is shown once any report in it was classified phishing.
                </p>
            </div>
        </div>

        @forelse ($campaigns as $campaign)
            @include('admin.partials.campaign', ['campaign' => $campaign, 'tz' => $tz])
        @empty
            <div class="panel">
                <div class="empty-state">
                    <div class="empty-state-icon"><x-icon name="radar" /></div>
                    <h3>No campaigns yet</h3>
                    <p>A campaign appears here when the same phishing email is analysed more than once.</p>
                </div>
            </div>
        @endforelse
    </section>

    <section class="admin-section" id="brands">
        <div class="admin-section-head">
            <div>
                <h2>Impersonated brands</h2>
                <p>Malaysian banks, e-wallets, couriers, government agencies and online services named in analysed emails, or linked to through a lookalike domain. The brand list is in config/brands.php.</p>
            </div>
        </div>

        <div class="dash-grid brand-grid" style="margin-top: 0;">
            <div class="admin-table-wrap">
                <table class="admin-table stack">
                    <thead>
                        <tr>
                            <th>Brand</th>
                            <th>Phishing</th>
                            <th>All mentions</th>
                            <th>Last {{ $trendWeeks }} weeks</th>
                            <th>Lookalike domains</th>
                        </tr>
                    </thead>
                    <tbody>
                        @forelse ($brands as $brand)
                            @php $peak = max(1, ...$brand['trend']); @endphp
                            <tr class="{{ $brand['phishing'] === 0 ? 'is-quiet' : '' }}">
                                <td class="brand-cell primary">
                                    {{ $brand['name'] }}
                                    <span class="sub">{{ $brand['category'] }}</span>
                                </td>
                                <td class="num" data-label="Phishing">{{ $brand['phishing'] }}</td>
                                <td class="num" data-label="All mentions">{{ $brand['mentions'] }}</td>
                                <td data-label="Last {{ $trendWeeks }} weeks">
                                    <svg class="spark" viewBox="0 0 {{ $trendWeeks * 8 - 2 }} 20" width="{{ $trendWeeks * 8 - 2 }}" height="20" role="img"
                                         aria-label="Phishing reports per week, oldest first: {{ implode(', ', $brand['trend']) }}">
                                        @foreach ($brand['trend'] as $i => $count)
                                            @php $h = $count ? max(3, (int) round($count / $peak * 20)) : 2; @endphp
                                            <rect x="{{ $i * 8 }}" y="{{ 20 - $h }}" width="6" height="{{ $h }}" rx="1" class="{{ $count ? 'on' : '' }}"><title>{{ $count }}</title></rect>
                                        @endforeach
                                    </svg>
                                </td>
                                <td data-label="Lookalikes">
                                    @forelse ($brand['lookalikes'] as $host)
                                        <span class="chip chip-mono chip-bad">{{ $host }}</span>
                                    @empty
                                        <span class="text-muted">—</span>
                                    @endforelse
                                </td>
                            </tr>
                        @empty
                            <tr><td colspan="5" class="empty">No analysed email names a known brand yet.</td></tr>
                        @endforelse
                    </tbody>
                </table>
            </div>

            <section class="panel panel-pad">
                <div class="panel-head">
                    <div>
                        <h3>By sector</h3>
                        <p>Phishing emails naming a brand in each sector.</p>
                    </div>
                </div>
                <div class="dist">
                    @forelse ($categories as $category => $count)
                        <div class="dist-row band-channel">
                            <span>{{ $category }}</span>
                            <span class="dist-count">{{ $count }}</span>
                            <div class="dist-bar"><span style="width: {{ round($count / $maxCategory * 100) }}%;"></span></div>
                        </div>
                    @empty
                        <p class="rank-empty">No brand named in a phishing email yet.</p>
                    @endforelse
                </div>
            </section>
        </div>
    </section>

    <section class="admin-section" id="indicators">
        <div class="admin-section-head">
            <div>
                <h2>Indicators</h2>
                <p>Domains VirusTotal flagged, and the red flags PanshengGuard raised most often.</p>
            </div>
        </div>
        <div class="dash-grid" style="margin-top: 0;">
            <section class="panel panel-pad">
                <div class="panel-head">
                    <div>
                        <h3>Most flagged domains</h3>
                        <p>Link domains VirusTotal engines reported as malicious or suspicious.</p>
                    </div>
                </div>
                @if ($domains)
                    <ol class="rank-list">
                        @foreach (array_slice($domains, 0, 8, true) as $domain => $d)
                            <li>
                                <span class="rank-name mono">{{ $domain }}</span>
                                <span class="rank-count">{{ $d['reports'] }} case{{ $d['reports'] === 1 ? '' : 's' }}</span>
                                <span class="rank-note">Worst result: {{ $d['engines'] }}{{ $d['total'] ? " of {$d['total']}" : '' }} engines said malicious</span>
                            </li>
                        @endforeach
                    </ol>
                @else
                    <p class="rank-empty">No link has been flagged by VirusTotal yet.</p>
                @endif
            </section>

            <section class="panel panel-pad">
                <div class="panel-head">
                    <div>
                        <h3>Most common red flags</h3>
                        <p>Signals that fired most often, across every analysis.</p>
                    </div>
                </div>
                @if ($signals)
                    <ol class="rank-list">
                        @foreach (array_slice($signals, 0, 8, true) as $signal => $count)
                            <li>
                                <span class="rank-name">{{ $signal }}</span>
                                <span class="rank-count">{{ $count }}</span>
                            </li>
                        @endforeach
                    </ol>
                @else
                    <p class="rank-empty">No red flags recorded yet.</p>
                @endif
            </section>
        </div>
    </section>
@endsection
