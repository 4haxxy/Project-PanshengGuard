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

    /** An .eml can add a VirusTotal lookup per attachment on top of the links. */
    public const EML_TIMEOUT = 60;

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
        $answer = $this->callApi('/api/analyze', [
            'email_text' => $emailText,
            'check_urls' => $checkUrls,
            'sender' => $sender,
        ], $clientId, self::TIMEOUT);

        if (!$answer['ok']) {
            return $answer;
        }

        // Hash the original before anything is masked or cut: this is the only
        // trace of the full email that is kept.
        return $this->store($answer['result'], $emailText, EvidenceLedger::fingerprint($emailText), $channel, $user, $sessionId);
    }

    /**
     * Analyse a whole email file (.eml): the text, plus the sender checks,
     * attachments and pictures only the file carries.
     *
     * The evidence hash covers the file exactly as received, byte for byte,
     * so anyone holding the original file can prove it is the one analysed.
     * The file itself is not kept.
     *
     * @param  string  $channel  "eml" for a file uploaded on the website,
     *                           "extension" for one the Gmail extension sent
     *
     * @return array{ok: bool, status: int, result?: array, scan?: Scan, error?: string}
     */
    public function analyzeEml(
        string $raw,
        bool $checkUrls,
        ?User $user,
        string $clientId,
        ?string $sessionId = null,
        string $channel = 'eml',
    ): array {
        $answer = $this->callApi('/api/analyze-eml', [
            'eml_base64' => base64_encode($raw),
            'check_urls' => $checkUrls,
        ], $clientId, self::EML_TIMEOUT);

        if (!$answer['ok']) {
            return $answer;
        }

        $result = $answer['result'];

        return $this->store(
            $result,
            (string) ($result['analysed_text'] ?? ''),
            ['sha256' => hash('sha256', $raw), 'bytes' => strlen($raw)],
            $channel,
            $user,
            $sessionId,
            self::emlReport($result['eml'] ?? null),
        );
    }

    /** @return array{ok: bool, status: int, result?: array, error?: string} */
    private function callApi(string $path, array $payload, string $clientId, int $timeout): array
    {
        $apiUrl = config('services.phishing_api.url');

        try {
            $response = Http::timeout($timeout)
                ->withHeaders(['X-Client-Id' => $clientId])
                ->post($apiUrl . $path, $payload);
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

        return ['ok' => true, 'status' => 200, 'result' => $response->json()];
    }

    /**
     * Store the scan and open its custody log.
     *
     * @param  array{sha256: string, bytes: int}  $evidence
     * @return array{ok: true, status: int, result: array, scan: Scan}
     */
    private function store(
        array $result,
        string $emailText,
        array $evidence,
        string $channel,
        ?User $user,
        ?string $sessionId,
        ?array $emlReport = null,
    ): array {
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
            'eml_report' => $emlReport,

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
     * The API's report on an .eml file, kept to the fields the site shows.
     *
     * The sender's full address is dropped (its domain is what the checks
     * use), the subject and sender name are masked like the excerpt, and
     * attachments are described by name, type, size and hash only.
     */
    private static function emlReport(mixed $eml): ?array
    {
        if (!is_array($eml)) {
            return null;
        }

        $text = fn (mixed $value, int $max = 200) => is_scalar($value) && trim((string) $value) !== ''
            ? Str::limit(trim((string) $value), $max, '…')
            : null;
        $domain = fn (mixed $value) => is_string($value) && preg_match('/^[a-z0-9.\-]{1,253}$/', strtolower($value)) ? strtolower($value) : null;
        $result = fn (mixed $value) => is_string($value) && preg_match('/^[a-z]{1,16}$/', $value) ? $value : null;
        $finding = fn (mixed $f) => [
            'code' => $text($f['code'] ?? '', 40),
            'text' => $text($f['text'] ?? '', 400),
            'severity' => in_array($f['severity'] ?? null, ['high', 'medium', 'info'], true) ? $f['severity'] : 'info',
        ];
        $virusTotal = fn (mixed $vt) => is_array($vt) ? [
            'status' => in_array($vt['status'] ?? null, ['malicious', 'suspicious', 'clean', 'unknown', 'error'], true) ? $vt['status'] : 'error',
            'malicious' => (int) ($vt['malicious'] ?? 0),
            'suspicious' => (int) ($vt['suspicious'] ?? 0),
            'total' => (int) ($vt['total'] ?? 0),
        ] : null;

        $auth = is_array($eml['auth'] ?? null) ? $eml['auth'] : [];
        $ip = $eml['origin_ip'] ?? null;

        return [
            'subject' => ($s = $text($eml['subject'] ?? null, 300)) ? PiiMasker::mask($s) : null,
            'from_name' => ($n = $text($eml['from_name'] ?? null, 120)) ? PiiMasker::mask($n) : null,
            'from_domain' => $domain($eml['from_domain'] ?? null),
            'reply_to_domain' => $domain($eml['reply_to_domain'] ?? null),
            'return_path_domain' => $domain($eml['return_path_domain'] ?? null),
            'date' => $text($eml['date'] ?? null, 80),
            'auth' => [
                'spf' => $result($auth['spf'] ?? null),
                'dkim' => $result($auth['dkim'] ?? null),
                'dmarc' => $result($auth['dmarc'] ?? null),
                'source' => $text($auth['source'] ?? null, 40),
            ],
            'received_hops' => (int) ($eml['received_hops'] ?? 0),
            'origin_ip' => is_string($ip) && filter_var($ip, FILTER_VALIDATE_IP) ? $ip : null,
            'attachments' => array_map(fn ($a) => [
                'filename' => $text($a['filename'] ?? 'unnamed', 200),
                'content_type' => $text($a['content_type'] ?? null, 100),
                'size' => (int) ($a['size'] ?? 0),
                'sha256' => is_string($a['sha256'] ?? null) && preg_match('/^[0-9a-f]{64}$/', $a['sha256']) ? $a['sha256'] : null,
                'inline' => (bool) ($a['inline'] ?? false),
                'is_image' => (bool) ($a['is_image'] ?? false),
                'flags' => array_map($finding, array_slice(array_filter((array) ($a['flags'] ?? []), 'is_array'), 0, 10)),
                'virustotal' => $virusTotal($a['virustotal'] ?? null),
                // Domains linked from inside a PDF attachment, hosts only.
                'pdf_links' => array_values(array_filter(array_map($domain, array_slice((array) ($a['pdf_links'] ?? []), 0, 15)))),
            ], array_slice(array_filter((array) ($eml['attachments'] ?? []), 'is_array'), 0, 25)),
            'images' => (int) ($eml['images'] ?? 0),
            'remote_images' => (int) ($eml['remote_images'] ?? 0),
            'body_words' => (int) ($eml['body_words'] ?? 0),
            'qr_codes' => array_map(fn ($q) => [
                'source' => $text($q['source'] ?? null, 200),
                'kind' => in_array($q['kind'] ?? null, ['link', 'payment', 'text'], true) ? $q['kind'] : 'text',
                'host' => $domain($q['host'] ?? null),
            ], array_slice(array_filter((array) ($eml['qr_codes'] ?? []), 'is_array'), 0, 20)),
            'findings' => array_map($finding, array_slice(array_filter((array) ($eml['findings'] ?? []), 'is_array'), 0, 30)),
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
