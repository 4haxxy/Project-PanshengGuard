{{-- Default page links for every paginator (set in AppServiceProvider). --}}
@if ($paginator->hasPages())
    <nav class="pagination" aria-label="Pages">
        <span class="pagination-info">
            {{ $paginator->firstItem() }}&ndash;{{ $paginator->lastItem() }} of {{ $paginator->total() }}
        </span>
        <div class="pagination-links">
            @if ($paginator->onFirstPage())
                <span class="page-btn is-disabled" aria-hidden="true"><x-icon name="chevron-left" /></span>
            @else
                <a class="page-btn" href="{{ $paginator->previousPageUrl() }}" rel="prev" aria-label="Previous page"><x-icon name="chevron-left" /></a>
            @endif

            @foreach ($elements as $element)
                @if (is_string($element))
                    <span class="page-btn is-disabled">{{ $element }}</span>
                @elseif (is_array($element))
                    @foreach ($element as $page => $url)
                        @if ($page == $paginator->currentPage())
                            <span class="page-btn is-current" aria-current="page">{{ $page }}</span>
                        @else
                            <a class="page-btn" href="{{ $url }}" aria-label="Page {{ $page }}">{{ $page }}</a>
                        @endif
                    @endforeach
                @endif
            @endforeach

            @if ($paginator->hasMorePages())
                <a class="page-btn" href="{{ $paginator->nextPageUrl() }}" rel="next" aria-label="Next page"><x-icon name="chevron-right" /></a>
            @else
                <span class="page-btn is-disabled" aria-hidden="true"><x-icon name="chevron-right" /></span>
            @endif
        </div>
    </nav>
@endif
