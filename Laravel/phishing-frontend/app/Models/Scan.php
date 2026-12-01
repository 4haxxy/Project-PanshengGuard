<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Factories\HasFactory;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;
use Illuminate\Database\Eloquent\Relations\HasMany;

class Scan extends Model
{
    use HasFactory;

    protected $fillable = [
        'user_id',
        'session_id',
        'email_snippet',
        'label',
        'probability',
        'sophistication_score',
        'risk',
        'techniques',
        'url_results',
        'tips',
        'checklist',
        'signals',
        'link_trusted',
        'clean_tokens',
        'evidence_sha256',
        'evidence_bytes',
        'evidence_source',
        'link_hosts',
        'eml_report',
    ];

    // verify_token, seal_sha256 and sealed_at are deliberately not fillable:
    // only App\Services\EvidenceLedger sets them.

    protected $casts = [
        'techniques' => 'array',
        'url_results' => 'array',
        'tips' => 'array',
        'checklist' => 'array',
        'signals' => 'array',
        'link_hosts' => 'array',
        'eml_report' => 'array',
        'link_trusted' => 'boolean',
        'probability' => 'float',
        'sophistication_score' => 'float',
        'evidence_bytes' => 'integer',
        'sealed_at' => 'datetime',
    ];

    public function user(): BelongsTo
    {
        return $this->belongsTo(User::class);
    }

    public function custodyEvents(): HasMany
    {
        return $this->hasMany(CustodyEvent::class)->orderBy('sequence');
    }

    /** Case number printed on the evidence report, e.g. PG-2026-000123. */
    public function caseNumber(): string
    {
        return sprintf('PG-%s-%06d', $this->created_at?->format('Y') ?? date('Y'), $this->id);
    }

    /**
     * True when the evidence hash covers a whole email file (.eml), byte for
     * byte, rather than pasted text: an upload on the website, or the
     * original message the Gmail extension took from Gmail.
     */
    public function evidenceIsFile(): bool
    {
        return $this->evidence_source === 'eml'
            || ($this->evidence_source === 'extension' && $this->eml_report !== null);
    }

    /** How the email reached PanshengGuard, as printed on reports. */
    public function acquisitionMethod(): string
    {
        return match (true) {
            $this->evidence_source === 'web' => 'Pasted on the PanshengGuard website',
            $this->evidence_source === 'eml' => 'Original email file (.eml) uploaded to PanshengGuard',
            $this->evidence_source === 'extension' && $this->eml_report !== null
                => 'Original email file (.eml) taken from Gmail by the PanshengGuard extension',
            $this->evidence_source === 'extension' => 'PanshengGuard Gmail extension',
            default => 'Not recorded (scan predates evidence capture)',
        };
    }
}
