<?php

namespace App\Http\Controllers\Admin;

use App\Http\Controllers\Controller;
use App\Models\AdminAuditLog;
use App\Models\CustodyEvent;
use App\Models\Scan;
use App\Models\User;
use App\Services\AdminAudit;
use App\Services\EvidenceLedger;
use App\Services\ThreatIntel;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;

class ScanController extends Controller
{
    public function index(Request $request, EvidenceLedger $ledger)
    {
        $filters = [
            'q' => trim((string) $request->query('q', '')),
            'label' => $request->query('label'),
            'source' => $request->query('source'),
            'owner' => $request->query('owner'),
            'user' => $request->integer('user') ?: null,
        ];

        $query = Scan::with('user:id,name,email')->latest('id');

        if ($filters['q'] !== '') {
            // A case number (PG-2026-000123), a bare id, or words from the excerpt.
            if (preg_match('/^(?:PG-\d{4}-)?0*(\d+)$/i', $filters['q'], $m)) {
                $query->whereKey((int) $m[1]);
            } else {
                $query->where('email_snippet', 'like', '%' . addcslashes($filters['q'], '%_\\') . '%');
            }
        }
        if (in_array($filters['label'], ['PHISHING', 'LEGITIMATE'], true)) {
            $query->where('label', $filters['label']);
        }
        match ($filters['source']) {
            'web', 'extension', 'eml' => $query->where('evidence_source', $filters['source']),
            'legacy' => $query->whereNull('evidence_source'),
            default => null,
        };
        match ($filters['owner']) {
            'guest' => $query->whereNull('user_id'),
            'user' => $query->whereNotNull('user_id'),
            default => null,
        };
        if ($filters['user']) {
            $query->where('user_id', $filters['user']);
        }

        $scans = $query->paginate(20)->withQueryString();

        // Only the 20 rows on this page are verified, so the list stays quick.
        $integrity = $scans->getCollection()->mapWithKeys(fn (Scan $scan) => [
            $scan->id => $scan->seal_sha256 ? $ledger->verify($scan)['intact'] : null,
        ]);

        return view('admin.scans.index', [
            'scans' => $scans,
            'integrity' => $integrity,
            'filters' => $filters,
            'filterUser' => $filters['user'] ? User::find($filters['user']) : null,
            'tz' => config('app.display_timezone', 'UTC'),
        ]);
    }

    /**
     * Opening a case is itself recorded, in the case's own custody log (which
     * the owner sees) and in the admin audit log. Once per case per session,
     * so reloading the page does not add an entry each time.
     */
    public function show(Request $request, Scan $scan, EvidenceLedger $ledger, AdminAudit $audit, ThreatIntel $threats)
    {
        $admin = $request->user();
        $sessionKey = "admin_viewed.{$scan->id}";

        if (!$request->session()->has($sessionKey)) {
            DB::transaction(function () use ($request, $scan, $ledger, $audit, $admin) {
                // A scan from before evidence capture has no custody log yet.
                // Seal it now (marked retrospective) so the access can be recorded.
                $sealedNow = !$scan->seal_sha256;
                $ledger->ensureSealed($scan);

                $ledger->append($scan, CustodyEvent::ADMIN_VIEWED, 'Administrator: ' . EvidenceLedger::actorLabel($admin), 'admin', [
                    'panel' => 'admin',
                ], $admin);

                $audit->record($admin, AdminAuditLog::CASE_VIEWED, 'scan', $scan->id, [
                    'case' => $scan->caseNumber(),
                    'sealed_now' => $sealedNow,
                ], $request->ip());
            });

            $request->session()->put($sessionKey, true);
            $scan->refresh();
        }

        return view('admin.scans.show', [
            'scan' => $scan->load('user:id,name,email'),
            'verification' => $ledger->verify($scan),
            'campaign' => $threats->campaignFor($scan),
            'brands' => $threats->brandsFor($scan),
            'tz' => config('app.display_timezone', 'UTC'),
        ]);
    }
}
