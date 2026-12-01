@extends('admin.layout')

@section('title', 'Cases — Admin — PanshengGuard')
@section('admin-heading', 'Cases')
@section('admin-lead', 'Every analysis from every user and guest. Only the masked excerpt of each email is stored. Opening a case is recorded in its custody log, which its owner can see.')

@php
    $sourceNames = ['web' => 'Website', 'extension' => 'Extension', 'eml' => '.eml file'];
    $filtered = $filters['q'] !== '' || $filters['label'] || $filters['source'] || $filters['owner'] || $filters['user'];
@endphp

@section('admin-content')
    <form method="GET" action="{{ route('admin.scans.index') }}" class="filter-bar" data-no-busy>
        <div class="filter-q">
            <label for="q">Search</label>
            <input type="search" id="q" name="q" value="{{ $filters['q'] }}" placeholder="Case number, id, or words from the excerpt">
        </div>
        <div>
            <label for="label">Verdict</label>
            <select id="label" name="label">
                <option value="">Any</option>
                <option value="PHISHING" @selected($filters['label'] === 'PHISHING')>Phishing</option>
                <option value="LEGITIMATE" @selected($filters['label'] === 'LEGITIMATE')>Legitimate</option>
            </select>
        </div>
        <div>
            <label for="source">Channel</label>
            <select id="source" name="source">
                <option value="">Any</option>
                <option value="web" @selected($filters['source'] === 'web')>Website</option>
                <option value="extension" @selected($filters['source'] === 'extension')>Gmail extension</option>
                <option value="eml" @selected($filters['source'] === 'eml')>Uploaded .eml file</option>
                <option value="legacy" @selected($filters['source'] === 'legacy')>Before evidence capture</option>
            </select>
        </div>
        <div>
            <label for="owner">Owner</label>
            <select id="owner" name="owner">
                <option value="">Anyone</option>
                <option value="user" @selected($filters['owner'] === 'user')>Signed-in users</option>
                <option value="guest" @selected($filters['owner'] === 'guest')>Guests</option>
            </select>
        </div>
        @if ($filters['user'])
            <input type="hidden" name="user" value="{{ $filters['user'] }}">
        @endif
        <div class="filter-actions">
            <button type="submit" class="btn btn-secondary">
                <x-icon name="search" />
                Filter
            </button>
            @if ($filtered)
                <a href="{{ route('admin.scans.index') }}" class="btn btn-ghost">Reset</a>
            @endif
        </div>
    </form>

    @if ($filters['user'])
        <p class="filter-note">
            <x-icon name="user" />
            Showing cases belonging to <strong>{{ $filterUser?->name ?? 'User #' . $filters['user'] }}</strong>.
            <a href="{{ route('admin.scans.index', array_filter(array_merge($filters, ['user' => null]))) }}">Show everyone&rsquo;s</a>
        </p>
    @endif

    <div class="admin-table-wrap">
        <table class="admin-table stack">
            <thead>
                <tr>
                    <th>Case</th>
                    <th>Analysed</th>
                    <th>Owner</th>
                    <th>Channel</th>
                    <th>Verdict</th>
                    <th>Integrity</th>
                </tr>
            </thead>
            <tbody>
                @forelse ($scans as $scan)
                    @php $intact = $integrity[$scan->id] ?? null; @endphp
                    <tr class="{{ $intact === false ? 'is-broken' : '' }}">
                        <td class="primary">
                            <a class="case-link" href="{{ route('admin.scans.show', $scan) }}">{{ $scan->caseNumber() }}</a>
                            <span class="snippet" title="{{ $scan->email_snippet }}">{{ $scan->email_snippet }}</span>
                        </td>
                        <td class="nowrap" data-label="Analysed">{{ $scan->created_at->copy()->setTimezone($tz)->format('d M Y, g:i A') }}</td>
                        <td data-label="Owner">
                            @if ($scan->user)
                                {{ $scan->user->name }}
                                <span class="sub">{{ $scan->user->email }}</span>
                            @elseif ($scan->user_id)
                                <span class="text-muted">Deleted account</span>
                            @else
                                <span class="text-muted">Guest</span>
                            @endif
                        </td>
                        <td class="nowrap" data-label="Channel">{{ $sourceNames[$scan->evidence_source] ?? '—' }}</td>
                        <td class="nowrap" data-label="Verdict">
                            <x-risk-badge :probability="$scan->probability" style="height: 24px; font-size: 0.66rem;" />
                            <span class="sub">{{ $scan->label }}</span>
                        </td>
                        <td class="nowrap" data-label="Integrity">
                            @if ($intact === true)
                                <span class="pill is-ok">&#10003; Intact</span>
                            @elseif ($intact === false)
                                <span class="pill is-bad">&#10007; Tampered</span>
                            @else
                                <span class="pill">Not sealed</span>
                            @endif
                        </td>
                    </tr>
                @empty
                    <tr><td colspan="6" class="empty">{{ $filtered ? 'No case matches these filters.' : 'No analyses yet.' }}</td></tr>
                @endforelse
            </tbody>
        </table>
    </div>

    {{ $scans->links() }}
@endsection
