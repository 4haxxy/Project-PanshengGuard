{{--
    Admin audit log entries.

    Expects:
      $entries   iterable of AdminAuditLog
      $tz        display timezone
      $brokenAt  ?int first entry whose hash no longer checks out
      $compact   bool, leave out the IP and hash columns
--}}
@php $compact = $compact ?? false; @endphp
<div class="admin-table-wrap">
    <table class="admin-table stack">
        <thead>
            <tr>
                <th>#</th>
                <th>When</th>
                <th>Administrator</th>
                <th>Action</th>
                <th>Details</th>
                @unless ($compact)
                    <th>IP</th>
                    <th>Entry hash</th>
                @endunless
            </tr>
        </thead>
        <tbody>
            @forelse ($entries as $entry)
                <tr class="{{ $brokenAt !== null && $entry->sequence >= $brokenAt ? 'is-broken' : '' }}">
                    <td class="num" data-label="Entry">#{{ $entry->sequence }}</td>
                    <td class="nowrap" data-label="When">
                        {{ $entry->occurred_at->setTimezone($tz)->format('d M Y, H:i:s') }}
                        <span class="sub mono">{{ $entry->occurred_at->utc()->format('Y-m-d\TH:i:s\Z') }}</span>
                    </td>
                    <td data-label="Administrator">{{ $entry->actor_label }}</td>
                    <td class="nowrap" data-label="Action">{{ $entry->label() }}</td>
                    <td data-label="Details">
                        @if ($entry->subject_type === 'scan' && $entry->subject_id)
                            <a href="{{ route('admin.scans.show', $entry->subject_id) }}">{{ $entry->summary() }}</a>
                        @else
                            {{ $entry->summary() }}
                        @endif
                    </td>
                    @unless ($compact)
                        <td class="num nowrap" data-label="IP">{{ $entry->ip ?? '—' }}</td>
                        <td class="num" data-label="Entry hash" title="{{ $entry->hash }}">{{ substr($entry->hash, 0, 12) }}&hellip;</td>
                    @endunless
                </tr>
            @empty
                <tr><td colspan="{{ $compact ? 5 : 7 }}" class="empty">Nothing yet. Opening a case, running an integrity check or changing an account adds an entry here.</td></tr>
            @endforelse
        </tbody>
    </table>
</div>
