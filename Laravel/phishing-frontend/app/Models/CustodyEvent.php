<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;
use LogicException;

/**
 * One entry in a scan's chain-of-custody log.
 *
 * Entries are written once by App\Services\EvidenceLedger and never changed.
 * The model refuses updates and deletes so that application code cannot
 * rewrite history by accident. Deleting the scan still removes its entries,
 * because the database cascade does not go through this model.
 */
class CustodyEvent extends Model
{
    public const ACQUIRED = 'evidence_acquired';
    public const ANALYSED = 'analysis_completed';
    public const SEALED = 'record_sealed';
    public const EXPORTED = 'report_exported';
    public const VERIFIED = 'report_verified';
    public const ADMIN_VIEWED = 'admin_viewed';

    /** Human-readable names, used by the report and the verification page. */
    public const LABELS = [
        self::ACQUIRED => 'Evidence acquired',
        self::ANALYSED => 'Analysis completed',
        self::SEALED => 'Record sealed',
        self::EXPORTED => 'Report exported',
        self::VERIFIED => 'Printed report verified',
        self::ADMIN_VIEWED => 'Viewed by administrator',
    ];

    public $timestamps = false;

    protected $guarded = [];

    protected $casts = [
        'details' => 'array',
        'occurred_at' => 'immutable_datetime',
        'sequence' => 'integer',
    ];

    protected static function booted(): void
    {
        static::updating(function () {
            throw new LogicException('Custody events are append-only and cannot be changed.');
        });

        static::deleting(function () {
            throw new LogicException('Custody events are append-only and cannot be deleted.');
        });
    }

    public function scan(): BelongsTo
    {
        return $this->belongsTo(Scan::class);
    }

    public function user(): BelongsTo
    {
        return $this->belongsTo(User::class);
    }

    public function label(): string
    {
        return self::LABELS[$this->action] ?? ucfirst(str_replace('_', ' ', $this->action));
    }

    /** One line describing the entry's details, for tables. */
    public function summary(): string
    {
        $d = $this->details ?? [];

        return match ($this->action) {
            self::ACQUIRED => sprintf(
                '%s, %s bytes, SHA-256 %s…',
                match (true) {
                    ($d['source'] ?? null) === 'eml' => 'Received as an uploaded .eml file',
                    ($d['form'] ?? null) === 'file' => 'Received via ' . ($d['source'] ?? 'unknown') . ' as the original email file (.eml)',
                    default => 'Received via ' . ($d['source'] ?? 'unknown'),
                },
                number_format((int) ($d['bytes'] ?? 0)),
                substr((string) ($d['sha256'] ?? ''), 0, 16),
            ),
            self::ANALYSED => sprintf(
                'Verdict %s, probability %s/10, %d link(s) checked with VirusTotal',
                $d['verdict'] ?? '?',
                $d['score'] ?? '?',
                (int) ($d['links_checked'] ?? 0),
            ),
            self::SEALED => ($d['retrospective'] ?? false)
                ? 'Sealed retrospectively: this scan was made before evidence capture, so the original email hash was not recorded'
                : 'Findings sealed, seal ' . substr((string) ($d['seal'] ?? ''), 0, 16) . '…',
            self::EXPORTED => 'Evidence report generated (' . ($d['format'] ?? 'PDF') . ')',
            self::VERIFIED => ($d['result'] ?? '') === 'match'
                ? 'Printed report checked on the verification page: matches the ledger'
                : 'Printed report checked on the verification page: DOES NOT match the ledger',
            self::ADMIN_VIEWED => 'Case opened in the PanshengGuard admin panel. Administrators see the masked excerpt and findings only.',
            default => '',
        };
    }
}
