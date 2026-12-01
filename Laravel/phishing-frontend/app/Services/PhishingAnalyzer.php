<?php

namespace App\Services;

use App\Models\Scan;
use App\Models\User;
use App\Support\PiiMasker;
use Illuminate\Http\Client\ConnectionException;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Str;

/**
 * Calls the detection service and records the result.
 *
 * Extracted so the web form and the browser extension share one path. They
 * differ only in how they authenticate and how they render the answer; the
 * work in between - calling the API, masking, persisting - must stay identical,
 * or a scan made from Gmail would be stored differently from the same scan made
 * on the website.
 */
class PhishingAnalyzer
{
    public const TIMEOUT = 30;

    public function __construct(private EvidenceLedger $ledger)
    {
    }

    /**
     * @param  string      $emailText  raw pasted text
     * @param  bool        $checkUrls  run the VirusTotal lookup
     * @param  User|null   $user       owner of the scan, null for a guest
     * @param  string      $clientId   rate-limit identity sent to the API
     * @param  string|null $sessionId  web session, for attributing guest scans
     * @param  string|null $sender     sender's address, when the caller knows it
     * @param  string      $channel    where the email came from: "web" or "extension"
     *
     * @return array{ok: bool, status: int, result?: array, scan?: Scan, error?: string}
     */
    public function analyze(
        string $emailText,
        bool $checkUrls,
        ?User $user,
        string $clientId,
        ?string $sessionId = null,
        ?string $sender = null,
        string $channel = 'web',
    ): array {
        $apiUrl = config('services.phishing_api.url');

        try {
            $response = Http::timeout(self::TIMEOUT)
                ->withHeaders(['X-Client-Id' => $clientId])
                ->post("{$apiUrl}/api/analyze", [
                    'email_text' => $emailText,
                    'check_urls' => $checkUrls,
                    'sender' => $sender,
                ]);
        } catch (ConnectionException $e) {
            Log::error('Phishing API connection failed: ' . $e->getMessage());

            return [
                'ok' => false,
                'status' => 503,
                'error' => 'Could not reach the analysis service. Please try again shortly.',
            ];
        }

        if ($response->failed()) {
            // FastAPI explains why it refused: input too long, rate limit
            // reached, nothing usable after preprocessing. Pass that through -
            // telling a rate-limited caller to "try again" only sends them
            // straight back into the limit.
            $detail = $response->json('detail');

            return [
                'ok' => false,
                'status' => $response->status(),
                'error' => is_string($detail) && trim($detail) !== ''
                    ? $detail
                    : 'Analysis service returned an error. Please try again.',
            ];
        }

        $result = $response->json();

        // Hash the original before anything is masked or cut: this is the only
        // trace of the full email that is kept.
        $evidence = EvidenceLedger::fingerprint($emailText);

        // The scan and its custody log are stored together or not at all, so
        // there is never a scan without a log.
        $scan = DB::transaction(fn () => tap(Scan::create([
            'user_id' => $user?->id,
            'session_id' => $sessionId,

            // Masked before it is stored, not just before it is analysed.
            // Mask first, then truncate, so a redaction cannot be cut in half
            // and leave a fragment of the original behind.
            'email_snippet' => Str::limit(PiiMasker::mask($emailText), 200),

            'label' => $result['label'],
            'probability' => $result['probability'],
            'sophistication_score' => $result['sophistication_score'],
            'risk' => $result['risk'],
            'techniques' => $result['techniques'],
            'url_results' => $result['url_results'] ?? [],
            'tips' => $result['tips'] ?? [],
            'checklist' => $result['checklist'] ?? [],
            'signals' => $result['signals'] ?? [],
            'link_trusted' => $result['link_trusted'] ?? null,
            'clean_tokens' => $result['clean_tokens'] ?? null,
            // Domains only, as the API sends them. Null from an API that
            // predates the field, so older scans and newer ones differ.
            'link_hosts' => self::linkHosts($result['links'] ?? null),

            'evidence_sha256' => $evidence['sha256'],
            'evidence_bytes' => $evidence['bytes'],
            'evidence_source' => $channel,
        ]), fn (Scan $scan) => $this->ledger->open($scan, $user, $channel)));

        return [
            'ok' => true,
            'status' => 200,
            'result' => $result,
            'scan' => $scan,
        ];
    }

    /**
     * The API's list of linked hosts, kept to plain lower-case host names.
     *
     * @return list<array{host: string, trusted: bool}>|null
     */
    private static function linkHosts(mixed $links): ?array
    {
        if (!is_array($links)) {
            return null;
        }

        $hosts = [];
        foreach ($links as $link) {
            $host = strtolower(trim((string) ($link['host'] ?? '')));
            if ($host !== '' && preg_match('/^[a-z0-9.\-]+$/', $host) && !isset($hosts[$host])) {
                $hosts[$host] = ['host' => $host, 'trusted' => (bool) ($link['trusted'] ?? false)];
            }
        }

        return array_slice(array_values($hosts), 0, 10);
    }
}
