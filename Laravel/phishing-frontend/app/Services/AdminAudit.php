<?php

namespace App\Services;

use App\Models\AdminAuditLog;
use App\Models\User;
use Carbon\CarbonImmutable;
use Illuminate\Support\Facades\DB;

/**
 * The administrators' activity log.
 *
 * Built like the custody log in EvidenceLedger: append-only, and each entry's
 * hash covers the entry before it, so an administrator cannot quietly edit or
 * remove a record of what they did. The first entry points at GENESIS.
 */
class AdminAudit
{
    public const GENESIS = '0000000000000000000000000000000000000000000000000000000000000000';

    /** Actor recorded for changes made with an artisan command. */
    public const CONSOLE = 'Console (php artisan)';

    public function record(
        ?User $admin,
        string $action,
        ?string $subjectType = null,
        ?int $subjectId = null,
        array $details = [],
        ?string $ip = null,
        ?string $actorLabel = null,
    ): AdminAuditLog {
        return DB::transaction(function () use ($admin, $action, $subjectType, $subjectId, $details, $ip, $actorLabel) {
            $last = AdminAuditLog::orderByDesc('sequence')->lockForUpdate()->first();

            $entry = new AdminAuditLog([
                'sequence' => ($last?->sequence ?? 0) + 1,
                'user_id' => $admin?->id,
                'actor_label' => $actorLabel ?? ($admin ? EvidenceLedger::actorLabel($admin) : self::CONSOLE),
                'action' => $action,
                'subject_type' => $subjectType,
                'subject_id' => $subjectId,
                'details' => $details,
                'ip' => $ip,
                'occurred_at' => CarbonImmutable::now('UTC')->startOfSecond(),
                'prev_hash' => $last?->hash ?? self::GENESIS,
            ]);
            $entry->hash = $this->entryHash($entry);
            $entry->save();

            return $entry;
        });
    }

    /**
     * Recompute every hash in order.
     *
     * @return array{intact: bool, broken_at: ?int, count: int, head: ?string}
     */
    public function verify(): array
    {
        $expectedPrev = self::GENESIS;
        $count = 0;
        $brokenAt = null;

        foreach (AdminAuditLog::orderBy('sequence')->cursor() as $entry) {
            $count++;

            $intact = $entry->sequence === $count
                && hash_equals($expectedPrev, (string) $entry->prev_hash)
                && hash_equals((string) $entry->hash, $this->entryHash($entry));

            if (!$intact) {
                $brokenAt = $entry->sequence;
                break;
            }

            $expectedPrev = $entry->hash;
        }

        return [
            'intact' => $brokenAt === null,
            'broken_at' => $brokenAt,
            'count' => $brokenAt === null ? $count : AdminAuditLog::count(),
            'head' => $brokenAt === null && $count > 0 ? $expectedPrev : null,
        ];
    }

    public function entryHash(AdminAuditLog $entry): string
    {
        return hash('sha256', EvidenceLedger::canonicalJson([
            'v' => 1,
            'seq' => $entry->sequence,
            'action' => $entry->action,
            'actor' => $entry->actor_label,
            'subject' => [$entry->subject_type, $entry->subject_id],
            'details' => $entry->details ?? [],
            'ip' => $entry->ip,
            'at' => $entry->occurred_at->utc()->format('Y-m-d\TH:i:s\Z'),
            'prev' => $entry->prev_hash,
        ]));
    }
}
