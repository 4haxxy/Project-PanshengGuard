<?php

namespace App\Http\Controllers\Admin;

use App\Http\Controllers\Controller;
use App\Models\AdminAuditLog;
use App\Models\Scan;
use App\Models\User;
use App\Services\AdminAudit;
use App\Services\EvidenceLedger;
use App\Services\SystemHealth;
use App\Services\ThreatIntel;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Carbon;

class DashboardController extends Controller
{
    public const CHART_DAYS = 30;

    public function index(SystemHealth $health, ThreatIntel $threats)
    {
        $since = Carbon::now()->subDays(self::CHART_DAYS - 1)->startOfDay();
        $days = collect(range(self::CHART_DAYS - 1, 0))->map(fn ($i) => Carbon::now()->subDays($i)->format('Y-m-d'));
        $perDay = $days->mapWithKeys(fn ($d) => [$d => ['PHISHING' => 0, 'LEGITIMATE' => 0]])->all();

        $totals = ['scans' => 0, 'phishing' => 0, 'guest' => 0, 'web' => 0, 'extension' => 0, 'eml' => 0, 'legacy' => 0, 'sealed' => 0];
        $techniques = [];

        // One pass over every scan. Only the columns the summaries need.
        $columns = ['id', 'user_id', 'label', 'techniques', 'evidence_source', 'seal_sha256', 'created_at'];
        foreach (Scan::select($columns)->cursor() as $scan) {
            $totals['scans']++;
            $totals['phishing'] += $scan->label === 'PHISHING' ? 1 : 0;
            $totals['guest'] += $scan->user_id === null ? 1 : 0;
            $totals['sealed'] += $scan->seal_sha256 ? 1 : 0;
            $totals[in_array($scan->evidence_source, ['web', 'extension', 'eml'], true) ? $scan->evidence_source : 'legacy']++;

            if ($scan->created_at >= $since) {
                $day = $scan->created_at->format('Y-m-d');
                if (isset($perDay[$day][$scan->label])) {
                    $perDay[$day][$scan->label]++;
                }
            }

            foreach ($scan->techniques ?? [] as $technique => $hits) {
                if (is_array($hits) && count($hits) > 0) {
                    $techniques[$technique] = ($techniques[$technique] ?? 0) + 1;
                }
            }

        }

        arsort($techniques);
        $intel = $threats->analyse();

        $lastSweep = AdminAuditLog::where('action', AdminAuditLog::INTEGRITY_SWEEP)->latest('sequence')->first();

        return view('admin.dashboard', [
            'totals' => $totals,
            'users' => [
                'total' => User::count(),
                'new_week' => User::where('created_at', '>=', Carbon::now()->subDays(7))->count(),
                'admins' => User::where('is_admin', true)->count(),
                'disabled' => User::whereNotNull('disabled_at')->count(),
                'tokens' => User::whereNotNull('api_token')->count(),
            ],
            'chart' => [
                'labels' => $days->map(fn ($d) => Carbon::parse($d)->format('d M'))->values()->all(),
                'phishing' => array_values(array_map(fn ($d) => $d['PHISHING'], $perDay)),
                'legitimate' => array_values(array_map(fn ($d) => $d['LEGITIMATE'], $perDay)),
            ],
            'techniques' => array_slice($techniques, 0, 4, true),
            'campaigns' => array_slice($intel['campaigns'], 0, 3),
            'campaignCount' => count($intel['campaigns']),
            'brands' => array_slice(array_values(array_filter($intel['brands'], fn ($b) => $b['phishing'] > 0)), 0, 5),
            'health' => $health->check(),
            'lastSweep' => $lastSweep,
            'recentAudit' => AdminAuditLog::latest('sequence')->limit(6)->get(),
            'tz' => config('app.display_timezone', 'UTC'),
        ]);
    }

    /** Recompute the seal and custody chain of every sealed case. */
    public function sweep(Request $request, EvidenceLedger $ledger, AdminAudit $audit): RedirectResponse
    {
        $result = $ledger->sweep();
        $audit->record($request->user(), AdminAuditLog::INTEGRITY_SWEEP, null, null, $result, $request->ip());

        $failed = count($result['failed']);

        return redirect()
            ->to(route('admin.dashboard') . '#integrity')
            ->with($failed ? 'error' : 'success', $failed
                ? "Integrity check finished: {$failed} of {$result['checked']} sealed case(s) failed. See the list below."
                : "Integrity check finished: all {$result['checked']} sealed case(s) are intact.");
    }
}
