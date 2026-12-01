<?php

namespace App\Services;

use App\Models\CustodyEvent;
use App\Models\Scan;
use App\Models\User;
use Carbon\CarbonImmutable;
use Illuminate\Support\Collection;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use LogicException;

/**
 * Evidence integrity and chain of custody for scans.
 *
 * Three hashes, each covering something different:
 *
 *  1. Evidence hash: SHA-256 of the email text as received. The email itself
 *     is not stored, so this is what lets the person holding the original
 *     prove later that their copy is the one that was analysed.
 *  2. Seal: SHA-256 over the stored findings (verdict, scores, techniques,
 *     VirusTotal results, evidence hash). Editing the row afterwards makes
 *     the recomputed seal differ from the stored one.
 *  3. Custody chain: every log entry hashes its own content plus the hash of
 *     the entry before it. The first entry points at the seal. Changing or
 *     removing any entry breaks every hash after it.
 *
 * Someone with write access to the database could still rewrite everything
 * consistently. The printed report guards against that: its QR code carries
 * the hash of its own export entry, and the verification page checks that
 * the entry is still in the chain.
 *
 * Follows the evidence-handling principles of ISO/IEC 27037 (identify,
 * collect, acquire, preserve). This is a prototype, not a certified tool.
 */
class EvidenceLedger
{
    public const ENGINE = 'PanshengGuard detection engine';
    public const LEDGER = 'PanshengGuard evidence ledger';
    public const PUBLIC_VERIFIER = 'Verification page (anonymous)';

    /** Hex characters of the export hash carried in the report's QR code. */
    public const QR_HASH_LENGTH = 16;

    /**
     * The exact text the evidence hash covers: line endings normalised to LF,
     * leading and trailing whitespace removed (the same set Laravel's
     * TrimStrings middleware strips). public/js/verify.js repeats this
     * byte for byte so a visitor can check their copy in the browser.
     */
    public static function canonicalEvidence(string $text): string
    {
        $text = str_replace(["\r\n", "\r"], "\n", $text);

        return preg_replace('~^[\s\x{FEFF}\x{200B}\x{200E}]+|[\s\x{FEFF}\x{200B}\x{200E}]+$~u', '', $text) ?? trim($text);
    }

    /** @return array{sha256: string, bytes: int} */
    public static function fingerprint(string $text): array
    {
        $canonical = self::canonicalEvidence($text);

        return ['sha256' => hash('sha256', $canonical), 'bytes' => strlen($canonical)];
    }

    /**
     * Seal a freshly stored scan and open its custody log with what just
     * happened to it: acquired, analysed, sealed.
     */
    public function open(Scan $scan, ?User $user, string $channel): void
    {
        DB::transaction(function () use ($scan, $user, $channel) {
            // Seal what the database holds, not what PHP happened to pass in.
            $scan->refresh();
            $this->seal($scan);

            // "form" says the hash covers a whole email file, when the
            // channel alone does not: the Gmail extension sends either the
            // message text or the original file.
            $acquired = [
                'source' => $channel,
                'sha256' => $scan->evidence_sha256,
                'bytes' => $scan->evidence_bytes,
            ];
            if ($channel !== 'eml' && $scan->eml_report !== null) {
                $acquired['form'] = 'file';
            }

            $this->append($scan, CustodyEvent::ACQUIRED, $user ? self::actorLabel($user) : 'Guest (not signed in)', $channel, $acquired, $user);

            $this->append($scan, CustodyEvent::ANALYSED, self::ENGINE, $channel, [
                'verdict' => $scan->label,
                'score' => number_format(round($scan->probability * 100) / 10, 1),
                'links_checked' => count($scan->url_results ?? []),
            ]);

            $this->append($scan, CustodyEvent::SEALED, self::LEDGER, null, [
                'seal' => $scan->seal_sha256,
                'retrospective' => false,
            ]);
        });
    }

    /**
     * Seal a scan made before evidence capture existed, the first time its
     * report is asked for. Its evidence hash stays empty, and the log says
     * the seal was added afterwards. Does nothing if the scan is sealed.
     */
    public function ensureSealed(Scan $scan): void
    {
        if ($scan->seal_sha256) {
            return;
        }

        DB::transaction(function () use ($scan) {
            $scan->refresh();
            if ($scan->seal_sha256) {
                return;
            }

            $this->seal($scan);
            $this->append($scan, CustodyEvent::SEALED, self::LEDGER, null, [
                'seal' => $scan->seal_sha256,
                'retrospective' => true,
            ]);
        });
    }

    /** Add one entry to the end of a scan's custody chain. */
    public function append(
        Scan $scan,
        string $action,
        string $actorLabel,
        ?string $channel,
        array $details = [],
        ?User $user = null,
    ): CustodyEvent {
        if (!$scan->seal_sha256) {
            throw new LogicException('A scan must be sealed before its custody log can be written.');
        }

        return DB::transaction(function () use ($scan, $action, $actorLabel, $channel, $details, $user) {
            $last = CustodyEvent::where('scan_id', $scan->id)
                ->orderByDesc('sequence')
                ->lockForUpdate()
                ->first();

            $event = new CustodyEvent([
                'scan_id' => $scan->id,
                'sequence' => ($last?->sequence ?? 0) + 1,
                'action' => $action,
                'user_id' => $user?->id,
                'actor_label' => $actorLabel,
                'channel' => $channel,
                'details' => $details,
                // Whole seconds: that is what the column stores, and the hash
                // has to be recomputable from the stored value.
                'occurred_at' => CarbonImmutable::now('UTC')->startOfSecond(),
                'prev_hash' => $last?->hash ?? $scan->seal_sha256,
            ]);
            $event->hash = $this->eventHash($scan, $event);
            $event->save();

            return $event;
        });
    }

    /**
     * Recompute every hash and report what still matches.
     *
     * @return array{
     *     sealed: bool, seal_ok: bool, chain_ok: bool, intact: bool,
     *     broken_at: ?int, events: Collection<int, CustodyEvent>, head: ?string
     * }
     */
    public function verify(Scan $scan): array
    {
        $events = $scan->custodyEvents()->get();
        $sealed = (bool) $scan->seal_sha256;
        $sealOk = $sealed && hash_equals($scan->seal_sha256, $this->computeSeal($scan));

        $expectedPrev = (string) $scan->seal_sha256;
        $brokenAt = null;

        foreach ($events->values() as $i => $event) {
            $intact = $event->sequence === $i + 1
                && hash_equals($expectedPrev, (string) $event->prev_hash)
                && hash_equals((string) $event->hash, $this->eventHash($scan, $event));

            if (!$intact) {
                $brokenAt = $event->sequence;
                break;
            }

            $expectedPrev = $event->hash;
        }

        $chainOk = $sealed && $events->isNotEmpty() && $brokenAt === null;

        return [
            'sealed' => $sealed,
            'seal_ok' => $sealOk,
            'chain_ok' => $chainOk,
            'intact' => $sealOk && $chainOk,
            'broken_at' => $brokenAt,
            'events' => $events,
            'head' => $events->last()?->hash,
        ];
    }

    /**
     * Verify every sealed scan, for the admin integrity check.
     *
     * @return array{checked: int, intact: int, unsealed: int,
     *     failed: list<array{id: int, case: string, problem: string}>}
     */
    public function sweep(): array
    {
        $checked = 0;
        $intact = 0;
        $failed = [];

        Scan::whereNotNull('seal_sha256')->chunkById(100, function ($scans) use (&$checked, &$intact, &$failed) {
            foreach ($scans as $scan) {
                $checked++;
                $result = $this->verify($scan);

                if ($result['intact']) {
                    $intact++;
                    continue;
                }

                $failed[] = [
                    'id' => $scan->id,
                    'case' => $scan->caseNumber(),
                    'problem' => !$result['seal_ok']
                        ? 'Findings changed after sealing (seal mismatch)'
                        : 'Custody log broken at entry #' . ($result['broken_at'] ?? '?'),
                ];
            }
        });

        return [
            'checked' => $checked,
            'intact' => $intact,
            'unsealed' => Scan::whereNull('seal_sha256')->count(),
            'failed' => $failed,
        ];
    }

    /**
     * Does a printed report still match the ledger? The QR code on the
     * report carries the sequence number of its export entry and the start
     * of that entry's hash.
     *
     * @return 'match'|'mismatch'|null  null when no report details were given
     */
    public function checkPrintedReport(Scan $scan, mixed $sequence, mixed $hashPrefix): ?string
    {
        if (!is_scalar($sequence) || !is_string($hashPrefix) || $hashPrefix === '') {
            return null;
        }

        $event = $scan->custodyEvents()
            ->where('sequence', (int) $sequence)
            ->where('action', CustodyEvent::EXPORTED)
            ->first();

        $matches = $event
            && strlen($hashPrefix) === self::QR_HASH_LENGTH
            && hash_equals(substr($event->hash, 0, self::QR_HASH_LENGTH), strtolower($hashPrefix))
            && $this->verify($scan)['chain_ok'];

        return $matches ? 'match' : 'mismatch';
    }

    public function computeSeal(Scan $scan): string
    {
        $findings = [
            'label' => $scan->label,
            // %F, not %f: %f follows the locale and could print a comma.
            'probability' => sprintf('%.6F', $scan->probability),
            'sophistication' => sprintf('%.4F', $scan->sophistication_score),
            'risk' => $scan->risk,
            'techniques' => $scan->techniques ?? [],
            'signals' => $scan->signals ?? [],
            'link_trusted' => $scan->link_trusted,
            'url_results' => $scan->url_results ?? [],
        ];

        // Scans from before the linked domains were recorded have no list.
        // Leaving the key out for them keeps their existing seals valid,
        // while a newer scan's list is sealed like the rest of its findings.
        if ($scan->link_hosts !== null) {
            $findings['link_hosts'] = $scan->link_hosts;
        }

        // Likewise the checks on an uploaded .eml file: attachments and their
        // hashes, sender authentication, QR codes.
        if ($scan->eml_report !== null) {
            $findings['eml_report'] = $scan->eml_report;
        }

        // The owner's id is left out on purpose: deleting the account sets it
        // to null, and that must not make an untouched record look tampered.
        return hash('sha256', self::canonicalJson([
            'v' => 1,
            'case' => $scan->caseNumber(),
            'token' => $scan->verify_token,
            'analysed_at' => $scan->created_at?->copy()->utc()->format('Y-m-d\TH:i:s\Z'),
            'evidence' => [
                'sha256' => $scan->evidence_sha256,
                'bytes' => $scan->evidence_bytes,
                'source' => $scan->evidence_source,
                'excerpt' => $scan->email_snippet,
            ],
            'findings' => $findings,
        ]));
    }

    public function eventHash(Scan $scan, CustodyEvent $event): string
    {
        return hash('sha256', self::canonicalJson([
            'v' => 1,
            'token' => $scan->verify_token,
            'seq' => $event->sequence,
            'action' => $event->action,
            'actor' => $event->actor_label,
            'channel' => $event->channel,
            'details' => $event->details ?? [],
            'at' => $event->occurred_at->utc()->format('Y-m-d\TH:i:s\Z'),
            'prev' => $event->prev_hash,
        ]));
    }

    /** JSON with object keys sorted, so the same data always gives the same bytes. */
    public static function canonicalJson(mixed $value): string
    {
        return json_encode(
            self::sortKeys($value),
            JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_PRESERVE_ZERO_FRACTION
                | JSON_INVALID_UTF8_SUBSTITUTE | JSON_THROW_ON_ERROR,
        );
    }

    public static function actorLabel(User $user): string
    {
        return trim((string) $user->name) !== '' ? $user->name : "User #{$user->id}";
    }

    private static function sortKeys(mixed $value): mixed
    {
        if (!is_array($value)) {
            return $value;
        }

        $value = array_map(self::sortKeys(...), $value);
        if (!array_is_list($value)) {
            ksort($value, SORT_STRING);
        }

        return $value;
    }

    private function seal(Scan $scan): void
    {
        if (!$scan->verify_token) {
            $scan->forceFill(['verify_token' => Str::random(32)]);
        }

        $scan->forceFill(['sealed_at' => now()]);
        $scan->forceFill(['seal_sha256' => $this->computeSeal($scan)])->save();
    }
}
