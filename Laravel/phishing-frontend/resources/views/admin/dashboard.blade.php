@extends('admin.layout')

@section('title', 'Admin — PanshengGuard')
@section('admin-heading', 'Admin panel')
@section('admin-lead', 'Every analysis on PanshengGuard, the health of the services behind it, and the integrity of the evidence it holds. Everything an administrator does here is logged.')

@php
    $local = fn ($dt) => $dt ? $dt->copy()->setTimezone($tz)->format('d M Y, g:i A') : '—';
    $bytes = function (?float $n) {
        if ($n === null) return '—';
        foreach (['B', 'KB', 'MB', 'GB', 'TB'] as $unit) {
            if ($n < 1024 || $unit === 'TB') return ($unit === 'B' ? (int) $n : number_format($n, 1)) . ' ' . $unit;
            $n /= 1024;
        }
    };
    $tqLabels = ['urgency' => 'Urgency', 'authority' => 'False Authority', 'fear' => 'Fear', 'scarcity' => 'Scarcity'];
    $phishRate = $totals['scans'] ? round($totals['phishing'] / $totals['scans'] * 100, 1) : 0;
    $maxChannel = max(1, $totals['web'], $totals['extension'], $totals['eml'], $totals['legacy']);
    $maxTechnique = max(1, ...array_values($techniques ?: [0]));

    $api = $health['api'];
    $vt = $health['virustotal'];
    $db = $health['database'];
    $app = $health['app'];
    $appState = ($app['debug'] && $app['env'] === 'production') ? 'warn' : 'ok';
@endphp

@section('admin-actions')
    <a href="{{ route('admin.scans.index') }}" class="btn btn-secondary">
        <x-icon name="file-search" />
        Browse cases
    </a>
@endsection

@section('admin-content')
    <div class="stats reveal">
        <div class="stat">
            <div class="stat-k">Cases analysed</div>
            <div class="stat-v">{{ number_format($totals['scans']) }}</div>
            <div class="stat-note">{{ $totals['scans'] - $totals['guest'] }} signed in &middot; {{ $totals['guest'] }} guest</div>
        </div>
        <div class="stat">
            <div class="stat-k">Phishing rate</div>
            <div class="stat-v is-danger">{{ number_format($phishRate, 1) }}<small>%</small></div>
            <div class="stat-note">{{ $totals['phishing'] }} phishing &middot; {{ $totals['scans'] - $totals['phishing'] }} legitimate</div>
        </div>
        <div class="stat">
            <div class="stat-k">Users</div>
            <div class="stat-v">{{ $users['total'] }}</div>
            <div class="stat-note">{{ $users['new_week'] }} new this week &middot; {{ $users['disabled'] }} disabled</div>
        </div>
        <div class="stat">
            <div class="stat-k">Evidence sealed</div>
            <div class="stat-v">{{ $totals['sealed'] }}<small>/ {{ $totals['scans'] }}</small></div>
            <div class="stat-note">{{ $totals['scans'] - $totals['sealed'] }} older case(s) not sealed yet</div>
        </div>
    </div>

    <div class="dash-grid">
        <section class="panel panel-pad reveal">
            <div class="panel-head">
                <div>
                    <h3>Last 30 days</h3>
                    <p>Analyses per day across all users and guests.</p>
                </div>
            </div>
            <div class="chart-wrap">
                <canvas id="adminTrend" aria-label="Analyses per day over the last 30 days"
                        data-chart='@json($chart)'></canvas>
            </div>
        </section>

        <section class="panel panel-pad reveal">
            <div class="panel-head">
                <div>
                    <h3>Where cases come from</h3>
                    <p>How the email reached PanshengGuard.</p>
                </div>
            </div>
            <div class="dist">
                @foreach ([
                    ['web', 'Website', 'band-channel'],
                    ['extension', 'Gmail extension', 'band-channel-alt'],
                    ['eml', 'Uploaded .eml file', 'band-channel-eml'],
                    ['legacy', 'Before evidence capture', 'band-channel-muted'],
                ] as [$key, $name, $band])
                    <div class="dist-row {{ $band }}">
                        <span>{{ $name }}</span>
                        <span class="dist-count">{{ $totals[$key] }}</span>
                        <div class="dist-bar"><span style="width: {{ round($totals[$key] / $maxChannel * 100) }}%;"></span></div>
                    </div>
                @endforeach
            </div>

            <div class="panel-head" style="margin-top: 32px;">
                <div>
                    <h3>Tactics seen</h3>
                    <p>Cases where each manipulation tactic was found.</p>
                </div>
            </div>
            <div class="dist">
                @forelse ($techniques as $technique => $count)
                    <div class="dist-row" style="--band: var(--tq-{{ $technique }}, var(--accent));">
                        <span>{{ $tqLabels[$technique] ?? ucfirst($technique) }}</span>
                        <span class="dist-count">{{ $count }}</span>
                        <div class="dist-bar"><span style="width: {{ round($count / $maxTechnique * 100) }}%;"></span></div>
                    </div>
                @empty
                    <p class="rank-empty">No tactics found yet.</p>
                @endforelse
            </div>
        </section>
    </div>

    <section class="admin-section" id="health">
        <div class="admin-section-head">
            <div>
                <h2>System health</h2>
                <p>Checked when this page loaded.</p>
            </div>
            <a href="{{ route('admin.dashboard') }}#health" class="btn btn-ghost btn-sm">
                <x-icon name="refresh" />
                Check again
            </a>
        </div>

        <div class="health-grid">
            <article class="health-card">
                <div class="health-card-head">
                    <span class="status-dot is-{{ $api['state'] }}" aria-hidden="true"></span>
                    <h3>Detection API</h3>
                </div>
                <p>{{ $api['detail'] }}</p>
                @if ($api['online'])
                    <ul class="health-facts">
                        <li><span>Model</span><span>{{ $api['model'] ?? '—' }}</span></li>
                        <li><span>Features</span><span>{{ $api['features'] ? number_format($api['features']) : '—' }}</span></li>
                        <li><span>Threshold</span><span>{{ isset($api['threshold']) ? number_format($api['threshold'], 2) : '—' }}</span></li>
                        <li><span>Trained</span><span>{{ $local($api['trained_at'] ?? null) }}</span></li>
                        <li><span>Dataset</span><span>{{ $api['dataset'] ?? '—' }}</span></li>
                    </ul>
                @else
                    <p class="field-hint">Start it with start-pansheng.ps1, or see logs\api.err.log.</p>
                @endif
            </article>

            <article class="health-card">
                <div class="health-card-head">
                    <span class="status-dot is-{{ $vt['state'] }}" aria-hidden="true"></span>
                    <h3>VirusTotal</h3>
                </div>
                <p>{{ $vt['detail'] }}</p>
                <ul class="health-facts">
                    <li><span>API key</span><span>{{ match ($vt['configured']) { true => 'Set', false => 'Not set', default => 'Unknown' } }}</span></li>
                    <li><span>Recent lookups answered</span><span>{{ $vt['sample'] ? "{$vt['answered']} of {$vt['sample']}" : '—' }}</span></li>
                    <li><span>Last link check</span><span>{{ $local($vt['last_at']) }}</span></li>
                </ul>
            </article>

            <article class="health-card">
                <div class="health-card-head">
                    <span class="status-dot is-ok" aria-hidden="true"></span>
                    <h3>Database</h3>
                </div>
                <p>{{ $db['driver'] === 'sqlite' ? 'SQLite' : ucfirst($db['driver']) }}{{ $db['size'] !== null ? ', ' . $bytes($db['size']) : '' }}</p>
                <ul class="health-facts">
                    <li><span>Users</span><span>{{ number_format($db['users']) }}</span></li>
                    <li><span>Cases</span><span>{{ number_format($db['scans']) }}</span></li>
                    <li><span>Custody entries</span><span>{{ number_format($db['custody_events']) }}</span></li>
                    <li><span>Audit entries</span><span>{{ number_format($db['audit_entries']) }}</span></li>
                </ul>
            </article>

            <article class="health-card">
                <div class="health-card-head">
                    <span class="status-dot is-{{ $appState }}" aria-hidden="true"></span>
                    <h3>Web server</h3>
                </div>
                <p>PHP {{ $app['php'] }} &middot; Laravel {{ $app['laravel'] }}</p>
                <ul class="health-facts">
                    <li><span>Environment</span><span>{{ $app['env'] }}</span></li>
                    <li><span>Debug mode</span><span>{{ $app['debug'] ? 'On' : 'Off' }}</span></li>
                    <li><span>Display timezone</span><span>{{ $app['timezone'] }}</span></li>
                    <li><span>Free disk</span><span>{{ $bytes($app['disk_free']) }}</span></li>
                </ul>
            </article>
        </div>
    </section>

    <section class="admin-section" id="integrity">
        <div class="admin-section-head">
            <div>
                <h2>Evidence integrity</h2>
                <p>Recomputes the seal and every custody-log hash of each sealed case. A case changed directly in the database fails here.</p>
            </div>
            <form method="POST" action="{{ route('admin.integrity') }}">
                @csrf
                <button type="submit" class="btn btn-primary" data-loading-text="Checking every case…">
                    <x-icon name="shield-check" />
                    Run integrity check
                </button>
            </form>
        </div>

        @if ($lastSweep === null)
            <div class="ev-status">
                <x-icon name="shield" />
                <div>
                    <h3>No integrity check has been run yet</h3>
                    <p>Run one to confirm that no sealed case has been changed since it was sealed.</p>
                </div>
            </div>
        @else
            @php
                $sweep = $lastSweep->details;
                $failedCases = $sweep['failed'] ?? [];
            @endphp
            <div class="ev-status {{ $failedCases ? 'is-bad' : 'is-ok' }}">
                <x-icon :name="$failedCases ? 'shield-x' : 'shield-check'" />
                <div>
                    <h3>
                        @if ($failedCases)
                            {{ count($failedCases) }} of {{ $sweep['checked'] }} sealed case(s) failed
                        @else
                            All {{ $sweep['checked'] }} sealed case(s) intact
                        @endif
                    </h3>
                    <p>
                        Last checked {{ $local($lastSweep->occurred_at) }} by {{ $lastSweep->actor_label }}.
                        @if (($sweep['unsealed'] ?? 0) > 0)
                            {{ $sweep['unsealed'] }} case(s) made before evidence capture are not sealed and were skipped.
                        @endif
                    </p>
                </div>
            </div>

            @if ($failedCases)
                <div class="admin-table-wrap" style="margin-top: 16px;">
                    <table class="admin-table stack">
                        <thead><tr><th>Case</th><th>Problem</th><th></th></tr></thead>
                        <tbody>
                            @foreach ($failedCases as $failed)
                                <tr class="is-broken">
                                    <td class="primary"><a class="case-link" href="{{ route('admin.scans.show', $failed['id']) }}">{{ $failed['case'] }}</a></td>
                                    <td data-label="Problem">{{ $failed['problem'] }}</td>
                                    <td class="nowrap bare"><a href="{{ route('admin.scans.show', $failed['id']) }}" class="link-arrow">Open case <x-icon name="arrow-right" /></a></td>
                                </tr>
                            @endforeach
                        </tbody>
                    </table>
                </div>
            @endif
        @endif
    </section>

    <section class="admin-section">
        <div class="admin-section-head">
            <div>
                <h2>Threat intelligence</h2>
                <p>Phishing campaigns and impersonated brands, found across every user&rsquo;s analyses.</p>
            </div>
            <a href="{{ route('admin.threats') }}" class="link-arrow">All threat intelligence <x-icon name="arrow-right" /></a>
        </div>
        <div class="dash-grid" style="margin-top: 0;">
            <section class="panel panel-pad">
                <div class="panel-head">
                    <div>
                        <h3>Top campaigns</h3>
                        <p>{{ $campaignCount }} campaign{{ $campaignCount === 1 ? '' : 's' }}: the same phishing email reported more than once.</p>
                    </div>
                </div>
                @if ($campaigns)
                    <ol class="rank-list">
                        @foreach ($campaigns as $campaign)
                            <li>
                                <a class="rank-name" href="{{ route('admin.threats') }}#{{ $campaign['key'] }}">{{ $campaign['title'] }}</a>
                                <span class="rank-count">{{ $campaign['reports'] }} reports</span>
                                <span class="rank-note">
                                    {{ $campaign['reporters'] }} reporter{{ $campaign['reporters'] === 1 ? '' : 's' }}
                                    &middot; last seen {{ $local($campaign['last_seen']) }}
                                    @if ($campaign['active']) &middot; <span class="pill is-bad">Active</span> @endif
                                    @if ($campaign['mixed']) &middot; <span class="pill is-warn">Verdicts disagree</span> @endif
                                </span>
                            </li>
                        @endforeach
                    </ol>
                @else
                    <p class="rank-empty">No phishing email has been reported more than once yet.</p>
                @endif
            </section>

            <section class="panel panel-pad">
                <div class="panel-head">
                    <div>
                        <h3>Most impersonated brands</h3>
                        <p>Brands named in emails classified phishing.</p>
                    </div>
                </div>
                @if ($brands)
                    <ol class="rank-list">
                        @foreach ($brands as $brand)
                            <li>
                                <span class="rank-name">{{ $brand['name'] }}</span>
                                <span class="rank-count">{{ $brand['phishing'] }} phishing</span>
                                <span class="rank-note">
                                    {{ $brand['category'] }}
                                    @if ($brand['lookalikes']) &middot; <span class="pill is-bad">{{ count($brand['lookalikes']) }} lookalike domain{{ count($brand['lookalikes']) === 1 ? '' : 's' }}</span> @endif
                                </span>
                            </li>
                        @endforeach
                    </ol>
                @else
                    <p class="rank-empty">No brand named in a phishing email yet.</p>
                @endif
            </section>
        </div>
    </section>

    <section class="admin-section">
        <div class="admin-section-head">
            <div>
                <h2>Recent admin activity</h2>
                <p>From the tamper-evident audit log.</p>
            </div>
            <a href="{{ route('admin.audit') }}" class="link-arrow">Full audit log <x-icon name="arrow-right" /></a>
        </div>
        @include('admin.partials.audit-table', ['entries' => $recentAudit, 'tz' => $tz, 'brokenAt' => null, 'compact' => true])
    </section>
@endsection

@push('scripts')
    <script src="https://cdn.jsdelivr.net/npm/chart.js@4.4.0/dist/chart.umd.min.js"></script>
@endpush
