{{--
    Chain-of-custody table, shared by the saved report page and the public
    verification page.

    Expects:
      $events    Collection<CustodyEvent>, in sequence order
      $brokenAt  ?int  first entry whose hash no longer checks out
      $tz        string display timezone
--}}
<div class="ev-log-wrap">
    <table class="ev-log">
        <thead>
            <tr>
                <th>#</th>
                <th>Date / time</th>
                <th>Action</th>
                <th>Handled by</th>
                <th>Details</th>
            </tr>
        </thead>
        <tbody>
            @forelse ($events as $event)
                <tr class="{{ $brokenAt !== null && $event->sequence >= $brokenAt ? 'is-broken' : '' }}">
                    <td class="seq">{{ $event->sequence }}</td>
                    <td class="when">
                        {{ $event->occurred_at->setTimezone($tz)->format('d M Y, H:i:s') }}
                        <small>{{ $event->occurred_at->utc()->format('Y-m-d\TH:i:s\Z') }}</small>
                    </td>
                    <td class="action">{{ $event->label() }}</td>
                    <td class="actor" data-label="Handled by">{{ $event->actor_label }}</td>
                    <td class="details">
                        {{ $event->summary() }}
                        <small class="entry-hash" title="Entry hash: {{ $event->hash }}">{{ substr($event->hash, 0, 16) }}&hellip;</small>
                    </td>
                </tr>
            @empty
                <tr><td colspan="5" class="text-muted">No custody entries yet.</td></tr>
            @endforelse
        </tbody>
    </table>
</div>
