<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;
use LogicException;

/**
 * One entry in the administrators' activity log.
 *
 * Written once by App\Services\AdminAudit and never changed. Like the custody
 * log, every entry hashes the one before it, so editing or removing an entry
 * shows up when the log is verified.
 */
class AdminAuditLog extends Model
{
    public const CASE_VIEWED = 'case_viewed';
    public const INTEGRITY_SWEEP = 'integrity_sweep';
    public const TOKEN_REVOKED = 'token_revoked';
    public const USER_DISABLED = 'user_disabled';
    public const USER_ENABLED = 'user_enabled';
    public const ADMIN_GRANTED = 'admin_granted';
    public const ADMIN_REVOKED = 'admin_revoked';
    public const SESSION_ENDED = 'session_ended';

    public const LABELS = [
        self::CASE_VIEWED => 'Opened a case',
        self::INTEGRITY_SWEEP => 'Ran integrity check',
        self::TOKEN_REVOKED => 'Revoked extension token',
        self::USER_DISABLED => 'Disabled account',
        self::USER_ENABLED => 'Re-enabled account',
        self::ADMIN_GRANTED => 'Granted admin rights',
        self::ADMIN_REVOKED => 'Removed admin rights',
        self::SESSION_ENDED => 'Signed out automatically',
    ];

    public $timestamps = false;

    protected $guarded = [];

    protected $casts = [
        'details' => 'array',
        'occurred_at' => 'immutable_datetime',
        'sequence' => 'integer',
        'subject_id' => 'integer',
    ];

    protected static function booted(): void
    {
        static::updating(function () {
            throw new LogicException('Audit log entries are append-only and cannot be changed.');
        });

        static::deleting(function () {
            throw new LogicException('Audit log entries are append-only and cannot be deleted.');
        });
    }

    public function user(): BelongsTo
    {
        return $this->belongsTo(User::class);
    }

    public function label(): string
    {
        return self::LABELS[$this->action] ?? ucfirst(str_replace('_', ' ', $this->action));
    }

    /** One line describing the entry, for tables. */
    public function summary(): string
    {
        $d = $this->details ?? [];

        return match ($this->action) {
            self::CASE_VIEWED => 'Case ' . ($d['case'] ?? "#{$this->subject_id}")
                . (($d['sealed_now'] ?? false) ? ' (sealed retrospectively so the access could be logged)' : ''),
            self::INTEGRITY_SWEEP => sprintf(
                '%d sealed case(s) checked: %d intact, %d failed, %d not sealed',
                (int) ($d['checked'] ?? 0),
                (int) ($d['intact'] ?? 0),
                count($d['failed'] ?? []),
                (int) ($d['unsealed'] ?? 0),
            ) . (empty($d['failed']) ? '' : ': ' . implode(', ', array_column($d['failed'], 'case'))),
            self::TOKEN_REVOKED, self::USER_DISABLED, self::USER_ENABLED,
            self::ADMIN_GRANTED, self::ADMIN_REVOKED, self::SESSION_ENDED => ($d['user'] ?? "User #{$this->subject_id}")
                . (isset($d['reason']) && $d['reason'] !== '' ? ': ' . $d['reason'] : ''),
            default => '',
        };
    }
}
