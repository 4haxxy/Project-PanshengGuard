<?php

namespace App\Services;

use App\Models\Scan;
use App\Support\BrandDetector;
use Illuminate\Support\Carbon;
use Illuminate\Support\Collection;
use Illuminate\Support\Str;

/**
 * Threat intelligence for the admin panel, built from scans already stored.
 *
 * Campaigns: the same phishing email reported more than once, by one person
 * or many. Scans are compared by the words the model read (clean_tokens,
 * already masked), weighted with TF-IDF so that words every phishing email
 * uses ("urgent", "account") count for less than the wording particular to
 * one email. A scan joins the campaign whose centre it is most similar to,
 * if that cosine similarity reaches SIMILARITY; otherwise it starts a new
 * one. Comparing with the centre rather than with any single member keeps
 * two different emails from being chained together through a third.
 *
 * Brands: which brands each email names or links to, from config/brands.php.
 *
 * Nothing new is collected for this: it reads the masked excerpt, the word
 * list and the link results that every scan already has.
 */
class ThreatIntel
{
    /** Cosine similarity at which a scan joins a campaign. */
    public const SIMILARITY = 0.6;

    /** Scans with fewer distinct words than this are too short to compare. */
    public const MIN_TOKENS = 6;

    /** A campaign seen within this many days is shown as active. */
    public const ACTIVE_DAYS = 7;

    /** Weeks of history in each brand's trend. */
    public const TREND_WEEKS = 8;

    private const COLUMNS = [
        'id', 'user_id', 'session_id', 'label', 'probability', 'email_snippet',
        'clean_tokens', 'url_results', 'signals', 'evidence_source', 'link_hosts', 'created_at',
    ];

    private ?array $result = null;

    public function __construct(private BrandDetector $detector)
    {
    }

    /**
     * Everything the threat intelligence page shows. Worked out once per
     * request; it reads every scan, which stays quick at the size of this
     * project (thousands, not millions).
     *
     * @return array{campaigns: list<array>, brands: list<array>, categories: array<string, int>,
     *     lookalikes: list<string>, domains: array<string, array>, signals: array<string, int>}
     */
    public function analyse(): array
    {
        if ($this->result !== null) {
            return $this->result;
        }

        $scans = Scan::with('user:id,name')->orderBy('id')->get(self::COLUMNS)->keyBy('id');

        $brandsByScan = $scans->map(fn (Scan $scan) => $this->detector->detect($this->text($scan), $this->hosts($scan)));

        return $this->result = [
            'campaigns' => $this->campaigns($scans, $brandsByScan),
            ...$this->brandStats($scans, $brandsByScan),
            ...$this->indicators($scans),
        ];
    }

    /** The campaign a scan belongs to, if any. */
    public function campaignFor(Scan $scan): ?array
    {
        foreach ($this->analyse()['campaigns'] as $campaign) {
            if ($campaign['scans']->has($scan->id)) {
                return $campaign;
            }
        }

        return null;
    }

    /** Brands one scan names or links to. */
    public function brandsFor(Scan $scan): array
    {
        return $this->detector->detect($this->text($scan), $this->hosts($scan));
    }

    /**
     * What a scan's own report shows: how often PanshengGuard has seen this
     * email, the brands it names, and each domain it links to with what is
     * known about it, whether or not VirusTotal was asked.
     *
     * Only counts come from other people's scans, never who reported them or
     * what their emails said.
     *
     * @return array{campaign: ?array, brands: list<array>, links: list<array>,
     *     has_links: bool, vt_checked: bool, channel: ?string}
     */
    public function forScan(Scan $scan): array
    {
        $campaign = $this->campaignFor($scan);
        $brands = $this->brandsFor($scan);

        $lookalikeOf = [];
        foreach ($brands as $name => $info) {
            foreach ($info['lookalikes'] as $host) {
                $lookalikeOf[$host] = $name;
            }
        }

        $virusTotal = [];
        foreach ($scan->url_results ?? [] as $result) {
            $host = BrandDetector::normaliseHost(parse_url((string) ($result['url'] ?? ''), PHP_URL_HOST));
            if ($host !== '' && !isset($virusTotal[$host])) {
                $virusTotal[$host] = $result;
            }
        }

        // Scans from before the domains were recorded fall back to the links
        // in the excerpt and the VirusTotal results; whether those are
        // trusted was not stored, so it stays unknown.
        $entries = $scan->link_hosts
            ?? array_map(fn ($host) => ['host' => $host, 'trusted' => null], $this->hosts($scan));

        // Hosts that came out of QR codes in an uploaded .eml file's pictures,
        // and out of its PDF attachments (host => file name).
        $qrHosts = array_filter(array_column($scan->eml_report['qr_codes'] ?? [], 'host'));
        $pdfHosts = [];
        foreach ($scan->eml_report['attachments'] ?? [] as $attachment) {
            foreach ($attachment['pdf_links'] ?? [] as $host) {
                $pdfHosts[$host] ??= $attachment['filename'];
            }
        }

        $links = [];
        foreach ($entries as $entry) {
            $host = BrandDetector::normaliseHost($entry['host'] ?? '');
            if ($host === '' || isset($links[$host])) {
                continue;
            }
            $links[$host] = [
                'host' => $host,
                'trusted' => isset($entry['trusted']) ? (bool) $entry['trusted'] : null,
                'lookalike_of' => $lookalikeOf[$host] ?? null,
                'virustotal' => $virusTotal[$host] ?? null,
                'via_qr' => in_array($host, $qrHosts, true),
                'via_pdf' => $pdfHosts[$host] ?? null,
            ];
        }

        return [
            'campaign' => $campaign ? [
                'key' => $campaign['key'],
                'reports' => $campaign['reports'],
                'reporters' => $campaign['reporters'],
                'phishing' => $campaign['phishing'],
                'legitimate' => $campaign['legitimate'],
                'first_seen' => $campaign['first_seen'],
                'active' => $campaign['active'],
            ] : null,
            'brands' => array_map(fn ($name, $info) => [
                'name' => $name,
                'category' => $info['category'],
                'lookalikes' => $info['lookalikes'],
                'official' => $this->detector->officialDomain($name),
            ], array_keys($brands), $brands),
            'links' => array_values($links),
            'has_links' => $scan->link_trusted !== null || $links !== [],
            'vt_checked' => !empty($scan->url_results),
            'channel' => $scan->evidence_source,
        ];
    }

    // ------------------------------------------------------------------
    // Campaigns
    // ------------------------------------------------------------------

    /**
     * @param  Collection<int, Scan>  $scans
     * @param  Collection<int, array>  $brandsByScan
     */
    private function campaigns(Collection $scans, Collection $brandsByScan): array
    {
        $vectors = $this->vectors($scans);
        $clusters = [];

        foreach ($vectors as $id => $vector) {
            $best = null;
            $bestSimilarity = 0.0;

            foreach ($clusters as $index => $cluster) {
                $similarity = self::dot($vector, $cluster['sum']) / $cluster['norm'];
                if ($similarity > $bestSimilarity) {
                    [$best, $bestSimilarity] = [$index, $similarity];
                }
            }

            if ($best !== null && $bestSimilarity >= self::SIMILARITY) {
                foreach ($vector as $term => $weight) {
                    $clusters[$best]['sum'][$term] = ($clusters[$best]['sum'][$term] ?? 0) + $weight;
                }
                $clusters[$best]['norm'] = sqrt(self::dot($clusters[$best]['sum'], $clusters[$best]['sum']));
                $clusters[$best]['members'][] = $id;
            } else {
                $clusters[] = ['sum' => $vector, 'norm' => 1.0, 'members' => [$id]];
            }
        }

        $campaigns = [];
        foreach ($clusters as $cluster) {
            // Eloquent's only() renumbers the keys, so key by id again.
            $members = $scans->only($cluster['members'])->keyBy('id');

            // A campaign is an email seen more than once that the model
            // flagged at least once. Repeats of ordinary mail are not.
            if ($members->count() < 2 || !$members->contains('label', 'PHISHING')) {
                continue;
            }

            $campaigns[] = $this->describe($members, $cluster, $vectors, $brandsByScan);
        }

        usort($campaigns, fn ($a, $b) => [$b['active'], $b['reports'], $b['last_seen']] <=> [$a['active'], $a['reports'], $a['last_seen']]);

        return $campaigns;
    }

    private function describe(Collection $members, array $cluster, array $vectors, Collection $brandsByScan): array
    {
        // The member closest to the centre names the campaign.
        $representative = $members->sortByDesc(fn (Scan $scan) => self::dot($vectors[$scan->id], $cluster['sum']))->first();

        arsort($cluster['sum']);
        $phishing = $members->where('label', 'PHISHING')->count();
        $lastSeen = $members->max('created_at');

        $reporters = $members->map(fn (Scan $scan) => $scan->user_id ? "u{$scan->user_id}" : 'g' . ($scan->session_id ?: "scan{$scan->id}"))->unique();

        $brands = [];
        $lookalikes = [];
        foreach ($members as $scan) {
            foreach ($brandsByScan[$scan->id] ?? [] as $name => $info) {
                $brands[$name] = true;
                array_push($lookalikes, ...$info['lookalikes']);
            }
        }

        return [
            'key' => sprintf('CMP-%04d', $members->first()->id),
            'title' => $this->title((string) $representative->email_snippet),
            'scans' => $members,
            'reports' => $members->count(),
            'reporters' => $reporters->count(),
            'users' => $reporters->filter(fn ($r) => $r[0] === 'u')->count(),
            'guests' => $reporters->filter(fn ($r) => $r[0] === 'g')->count(),
            'phishing' => $phishing,
            'legitimate' => $members->count() - $phishing,
            'mixed' => $phishing < $members->count(),
            'avg_score' => round($members->avg('probability') * 10, 1),
            'first_seen' => $members->min('created_at'),
            'last_seen' => $lastSeen,
            'active' => $lastSeen >= Carbon::now()->subDays(self::ACTIVE_DAYS),
            'keywords' => array_slice(array_keys($cluster['sum']), 0, 6),
            'brands' => array_keys($brands),
            'lookalikes' => array_values(array_unique($lookalikes)),
            'flagged_domains' => $this->flaggedHosts($members),
            'channels' => [
                'web' => $members->where('evidence_source', 'web')->count(),
                'extension' => $members->where('evidence_source', 'extension')->count(),
                'eml' => $members->where('evidence_source', 'eml')->count(),
                'legacy' => $members->whereNull('evidence_source')->count(),
            ],
        ];
    }

    /**
     * TF-IDF vectors of each scan's word list, scaled to length 1.
     *
     * @return array<int, array<string, float>>  scan id => term => weight
     */
    private function vectors(Collection $scans): array
    {
        $counts = [];
        $documentFrequency = [];

        foreach ($scans as $id => $scan) {
            $terms = array_filter(
                preg_split('/\s+/', mb_strtolower((string) $scan->clean_tokens)) ?: [],
                fn ($t) => mb_strlen($t) >= 3 && !ctype_digit($t),
            );
            $tf = array_count_values($terms);

            if (count($tf) < self::MIN_TOKENS) {
                continue;
            }

            $counts[$id] = $tf;
            foreach ($tf as $term => $_) {
                $documentFrequency[$term] = ($documentFrequency[$term] ?? 0) + 1;
            }
        }

        // Smoothed IDF, as scikit-learn computes it.
        $n = count($scans);
        $vectors = [];
        foreach ($counts as $id => $tf) {
            $vector = [];
            foreach ($tf as $term => $count) {
                $vector[(string) $term] = (1 + log($count)) * (log((1 + $n) / (1 + $documentFrequency[$term])) + 1);
            }
            $norm = sqrt(self::dot($vector, $vector)) ?: 1.0;
            $vectors[$id] = array_map(fn ($w) => $w / $norm, $vector);
        }

        return $vectors;
    }

    private static function dot(array $a, array $b): float
    {
        if (count($a) > count($b)) {
            [$a, $b] = [$b, $a];
        }

        $sum = 0.0;
        foreach ($a as $term => $weight) {
            if (isset($b[$term])) {
                $sum += $weight * $b[$term];
            }
        }

        return $sum;
    }

    /** First line of the excerpt, without "Fwd:", "Re:" or "Subject:". */
    private function title(string $snippet): string
    {
        foreach (preg_split('/\R/u', $snippet) ?: [] as $line) {
            $line = trim(preg_replace('/^\s*(?:(?:fwd?|re|subject)\s*:\s*)+/iu', '', $line) ?? '');
            if ($line !== '') {
                return Str::limit($line, 80);
            }
        }

        return 'Untitled email';
    }

    // ------------------------------------------------------------------
    // Brands
    // ------------------------------------------------------------------

    private function brandStats(Collection $scans, Collection $brandsByScan): array
    {
        $trendStart = Carbon::now()->startOfWeek()->subWeeks(self::TREND_WEEKS - 1);
        $stats = [];
        $categories = [];
        $lookalikes = [];

        foreach ($scans as $id => $scan) {
            $isPhishing = $scan->label === 'PHISHING';

            foreach ($brandsByScan[$id] ?? [] as $name => $info) {
                $stats[$name] ??= [
                    'name' => $name,
                    'category' => $info['category'],
                    'phishing' => 0,
                    'mentions' => 0,
                    'last_phishing' => null,
                    'lookalikes' => [],
                    'trend' => array_fill(0, self::TREND_WEEKS, 0),
                ];

                $stats[$name]['mentions']++;
                array_push($stats[$name]['lookalikes'], ...$info['lookalikes']);
                array_push($lookalikes, ...$info['lookalikes']);

                if ($isPhishing) {
                    $stats[$name]['phishing']++;
                    $stats[$name]['last_phishing'] = $scan->created_at;
                    $categories[$info['category']] = ($categories[$info['category']] ?? 0) + 1;

                    if ($scan->created_at >= $trendStart) {
                        $week = min(self::TREND_WEEKS - 1, (int) floor($trendStart->diffInDays($scan->created_at) / 7));
                        $stats[$name]['trend'][$week]++;
                    }
                }
            }
        }

        foreach ($stats as &$brand) {
            $brand['lookalikes'] = array_values(array_unique($brand['lookalikes']));
        }
        unset($brand);

        usort($stats, fn ($a, $b) => [$b['phishing'], $b['mentions'], $a['name']] <=> [$a['phishing'], $a['mentions'], $b['name']]);
        arsort($categories);

        return [
            'brands' => $stats,
            'categories' => $categories,
            'lookalikes' => array_values(array_unique($lookalikes)),
        ];
    }

    // ------------------------------------------------------------------
    // Indicators: flagged domains and red flags
    // ------------------------------------------------------------------

    private function indicators(Collection $scans): array
    {
        $domains = [];
        $signals = [];

        foreach ($scans as $scan) {
            foreach (array_unique($scan->signals ?? []) as $signal) {
                if (is_string($signal) && $signal !== '') {
                    $signals[$signal] = ($signals[$signal] ?? 0) + 1;
                }
            }

            foreach ($scan->url_results ?? [] as $result) {
                $malicious = (int) ($result['malicious'] ?? 0);
                $host = BrandDetector::normaliseHost(parse_url((string) ($result['url'] ?? ''), PHP_URL_HOST));

                if ($malicious + (int) ($result['suspicious'] ?? 0) > 0 && $host !== '') {
                    $domains[$host] ??= ['reports' => 0, 'engines' => 0, 'total' => 0];
                    $domains[$host]['reports']++;
                    // Keep the worst result seen for the domain.
                    if ($malicious >= $domains[$host]['engines']) {
                        $domains[$host]['engines'] = $malicious;
                        $domains[$host]['total'] = (int) ($result['total'] ?? 0);
                    }
                }
            }
        }

        arsort($signals);
        uasort($domains, fn ($a, $b) => [$b['reports'], $b['engines']] <=> [$a['reports'], $a['engines']]);

        return ['domains' => $domains, 'signals' => $signals];
    }

    // ------------------------------------------------------------------
    // Reading a scan
    // ------------------------------------------------------------------

    private function text(Scan $scan): string
    {
        return mb_strtolower($scan->email_snippet . "\n" . $scan->clean_tokens);
    }

    /**
     * Hosts the scan links to: every linked domain the API recorded (newer
     * scans), plus links in the excerpt and in the VirusTotal results.
     */
    private function hosts(Scan $scan): array
    {
        $hosts = array_column($scan->link_hosts ?? [], 'host');

        preg_match_all('~https?://([^/\s\'"<>()\[\]]+)~i', (string) $scan->email_snippet, $m);
        foreach ($m[1] as $authority) {
            // Drop any "user:password@" in front of the host.
            $hosts[] = substr((string) strrchr('@' . $authority, '@'), 1);
        }

        foreach ($scan->url_results ?? [] as $result) {
            $hosts[] = (string) parse_url((string) ($result['url'] ?? ''), PHP_URL_HOST);
        }

        return array_values(array_unique(array_filter(array_map([BrandDetector::class, 'normaliseHost'], $hosts))));
    }

    private function flaggedHosts(Collection $members): array
    {
        $hosts = [];
        foreach ($members as $scan) {
            foreach ($scan->url_results ?? [] as $result) {
                if ((int) ($result['malicious'] ?? 0) + (int) ($result['suspicious'] ?? 0) > 0) {
                    $hosts[] = BrandDetector::normaliseHost(parse_url((string) ($result['url'] ?? ''), PHP_URL_HOST));
                }
            }
        }

        return array_values(array_unique(array_filter($hosts)));
    }
}
