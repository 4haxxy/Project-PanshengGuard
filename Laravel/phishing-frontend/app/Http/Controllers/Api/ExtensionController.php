<?php

namespace App\Http\Controllers\Api;

use App\Http\Controllers\Controller;
use App\Models\Scan;
use App\Services\PhishingAnalyzer;
use App\Services\ThreatIntel;
use App\Support\SeriousSigns;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;

/**
 * JSON endpoints for the browser extension.
 *
 * The web routes return rendered pages, which an extension cannot use. These
 * return the verdict as data and let the extension draw its own banner, while
 * still going through PhishingAnalyzer - so a scan started in Gmail is stored
 * and attributed exactly like one started on the website, and shows up in the
 * same history and dashboard.
 */
class ExtensionController extends Controller
{
    /** Same limit as an upload on the website. */
    public const EML_MAX_KB = 10240;

    public function __construct(private PhishingAnalyzer $analyzer, private ThreatIntel $intel)
    {
    }

    /**
     * Cheap call the extension makes on startup to confirm the token works,
     * so it can say "not connected" before the user tries to scan anything.
     */
    public function ping(Request $request): JsonResponse
    {
        return response()->json([
            'ok' => true,
            'user' => [
                'name' => $request->user()->name,
                'email' => $request->user()->email,
            ],
        ]);
    }

    /** The message text, read from the page Gmail shows. */
    public function analyze(Request $request): JsonResponse
    {
        $validated = $request->validate([
            'email_text' => 'required|string|max:50000',
            'sender' => 'sometimes|nullable|string|max:320',
            'check_urls' => 'sometimes|boolean',
        ]);

        $user = $request->user();

        $outcome = $this->analyzer->analyze(
            emailText: $validated['email_text'],
            checkUrls: $request->boolean('check_urls', false),
            user: $user,
            clientId: 'user:' . $user->id,
            sender: $validated['sender'] ?? null,
            channel: 'extension',
        );

        return $this->respond($outcome, $request->boolean('check_urls', false));
    }

    /**
     * The original message as Gmail stores it (.eml): the text plus the
     * sender checks, attachments and pictures that only the file carries.
     * The file is read in memory and not kept, as on the website.
     *
     * With check_urls, its links are checked with VirusTotal and its
     * attachments' fingerprints looked up there; the files themselves are
     * never uploaded.
     */
    public function analyzeEml(Request $request): JsonResponse
    {
        $request->validate([
            'eml_file' => 'required|file|max:' . self::EML_MAX_KB,
            'check_urls' => 'sometimes|boolean',
        ], [
            'eml_file.max' => 'This email is larger than 10 MB, too large for a full check.',
        ]);

        $user = $request->user();

        $outcome = $this->analyzer->analyzeEml(
            raw: (string) file_get_contents($request->file('eml_file')->getRealPath()),
            checkUrls: $request->boolean('check_urls', false),
            user: $user,
            clientId: 'user:' . $user->id,
            channel: 'extension',
        );

        return $this->respond($outcome, $request->boolean('check_urls', false));
    }

    /**
     * The verdict as the extension's banner needs it.
     *
     * Trimmed rather than the whole API payload - clean_tokens would be dead
     * weight on every email opened. `techniques` IS included though: it
     * carries the actual words that matched, which is what lets the extension
     * mark them up inside the message rather than only naming them in a
     * banner.
     */
    private function respond(array $outcome, bool $checkUrls): JsonResponse
    {
        if (!$outcome['ok']) {
            return response()->json([
                'error' => 'analysis_failed',
                'message' => $outcome['error'],
            ], $outcome['status']);
        }

        $result = $outcome['result'];
        /** @var Scan $scan */
        $scan = $outcome['scan'];
        $eml = $scan->eml_report;

        // The same serious warning signs the website report puts above
        // everything else, so the banner raises the same alarm.
        $warnings = SeriousSigns::for($eml, $this->intel->forScan($scan))['all'];

        return response()->json([
            'ok' => true,
            'scan_id' => $scan->id,
            'label' => $result['label'],
            'risk' => $result['risk'],
            'probability' => round($result['probability'] * 100, 1),
            'sophistication_score' => $result['sophistication_score'],
            'signals' => $result['signals'] ?? [],
            'techniques' => $this->matchedTerms($result['techniques'] ?? []),
            'link_trusted' => $result['link_trusted'] ?? null,
            'full_check' => $eml !== null,
            'warnings' => array_slice($warnings, 0, 6),
            'email_file' => $eml ? $this->emailFile($eml) : null,
            'virustotal' => $checkUrls ? $this->virusTotal($scan) : null,
            'detail_url' => route('history.show', $scan),
        ]);
    }

    /**
     * What VirusTotal said, counted: links checked, attachment fingerprints
     * looked up, how many it flags, and how many it could not answer for
     * (the free tier allows four requests a minute).
     *
     * @return array{links: int, files: int, flagged: int, unchecked: int}
     */
    private function virusTotal(Scan $scan): array
    {
        $statuses = array_merge(
            array_column($scan->url_results ?? [], 'status'),
            array_filter(array_map(
                fn ($a) => $a['virustotal']['status'] ?? null,
                $scan->eml_report['attachments'] ?? [],
            )),
        );

        return [
            'links' => count($scan->url_results ?? []),
            'files' => count(array_filter($scan->eml_report['attachments'] ?? [], fn ($a) => ($a['virustotal'] ?? null) !== null)),
            'flagged' => count(array_intersect($statuses, ['malicious', 'suspicious'])),
            'unchecked' => count(array_keys($statuses, 'error', true)),
        ];
    }

    /**
     * What the whole file showed, short enough for a banner: sender checks,
     * attachments with their warnings, QR codes and pictures, and the
     * findings worth reading. The full list is on the report.
     */
    private function emailFile(array $eml): array
    {
        $notable = fn (array $items) => array_values(array_filter(
            $items,
            fn ($f) => in_array($f['severity'] ?? null, ['high', 'medium'], true),
        ));

        return [
            'auth' => [
                'spf' => $eml['auth']['spf'] ?? null,
                'dkim' => $eml['auth']['dkim'] ?? null,
                'dmarc' => $eml['auth']['dmarc'] ?? null,
            ],
            'from_domain' => $eml['from_domain'] ?? null,
            'attachments' => array_map(fn ($a) => [
                'name' => $a['filename'],
                'warnings' => array_column($notable($a['flags'] ?? []), 'text'),
                // malicious, suspicious, clean, unknown (never seen), error, or null when not looked up
                'virustotal' => $a['virustotal']['status'] ?? null,
            ], array_slice(array_values(array_filter(
                $eml['attachments'] ?? [],
                fn ($a) => !($a['inline'] ?? false) || !($a['is_image'] ?? false),
            )), 0, 10)),
            'pictures' => (int) ($eml['images'] ?? 0),
            'qr_codes' => count($eml['qr_codes'] ?? []),
            'findings' => array_map(fn ($f) => [
                'text' => $f['text'],
                'severity' => $f['severity'],
            ], array_slice($notable($eml['findings'] ?? []), 0, 6)),
        ];
    }

    /**
     * Drop the techniques that found nothing, so the extension does not have
     * to filter empty buckets before highlighting.
     *
     * @param  array<string, array<int, string>>  $techniques
     * @return array<string, array<int, string>>
     */
    private function matchedTerms(array $techniques): array
    {
        return array_filter($techniques, fn ($hits) => is_array($hits) && count($hits) > 0);
    }
}
