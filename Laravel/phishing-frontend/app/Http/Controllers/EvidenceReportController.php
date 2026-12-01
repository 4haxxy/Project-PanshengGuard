<?php

namespace App\Http\Controllers;

use App\Models\CustodyEvent;
use App\Models\Scan;
use App\Services\EvidenceLedger;
use App\Support\QrSvg;
use Barryvdh\DomPDF\Facade\Pdf;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;
use Symfony\Component\HttpFoundation\Response;

/**
 * The chain-of-custody evidence report (PDF) and its public verification page.
 */
class EvidenceReportController extends Controller
{
    public function __construct(private EvidenceLedger $ledger)
    {
    }

    /**
     * Generate the PDF. A POST, not a link: every export is a custody event,
     * and a GET would also be fired by link prefetching and by PDF viewers
     * that request the same file twice, filling the log with exports nobody
     * made.
     */
    public function download(Scan $scan): Response
    {
        if ($scan->user_id === null || $scan->user_id !== Auth::id()) {
            abort(403);
        }

        $user = Auth::user();
        $this->ledger->ensureSealed($scan);

        $export = $this->ledger->append(
            $scan,
            CustodyEvent::EXPORTED,
            EvidenceLedger::actorLabel($user),
            'web',
            ['format' => 'PDF'],
            $user,
        );

        $verification = $this->ledger->verify($scan);
        $verifyUrl = route('evidence.verify', $scan->verify_token);
        $qrUrl = $verifyUrl . '?' . http_build_query([
            'r' => $export->sequence,
            'h' => substr($export->hash, 0, EvidenceLedger::QR_HASH_LENGTH),
        ]);

        $pdf = Pdf::loadView('reports.evidence', [
            'scan' => $scan,
            'user' => $user,
            'export' => $export,
            'verification' => $verification,
            'verifyUrl' => $verifyUrl,
            'qr' => QrSvg::dataUri($qrUrl, 150),
            'logo' => 'data:image/svg+xml;base64,' . base64_encode((string) file_get_contents(public_path('favicon.svg'))),
            'tz' => config('app.display_timezone', 'UTC'),
        ])
            ->setPaper('a4')
            // Embed only the glyphs used: about 1 MB down to under 100 KB.
            ->setOption('isFontSubsettingEnabled', true);

        return $pdf->download("PanshengGuard-Evidence-{$scan->caseNumber()}-{$export->sequence}.pdf");
    }

    /**
     * Public page reached from the report's QR code. Anyone holding the
     * report can open it, so it shows the integrity checks and the custody
     * log, but not the email excerpt or the owner's email address.
     */
    public function verify(Request $request, string $token)
    {
        $scan = Scan::where('verify_token', $token)->first();
        if (!$scan) {
            abort(404);
        }

        $printed = $this->ledger->checkPrintedReport($scan, $request->query('r'), $request->query('h'));

        // Someone holding a printed report checked it: that is a custody
        // event. Logged once per browser session per scan, so reloading the
        // page does not fill the log, and only when report details came in
        // through the QR code, so plain visits to the link are not logged.
        $seenKey = 'evidence_verified.' . $scan->id;
        if ($printed !== null && !$request->session()->get($seenKey)) {
            $this->ledger->append(
                $scan,
                CustodyEvent::VERIFIED,
                EvidenceLedger::PUBLIC_VERIFIER,
                'verify',
                ['result' => $printed, 'report' => (int) $request->query('r')],
            );
            $request->session()->put($seenKey, true);
        }

        return view('evidence.verify', [
            'scan' => $scan,
            'printed' => $printed,
            'printedSequence' => (int) $request->query('r'),
            'verification' => $this->ledger->verify($scan),
            'tz' => config('app.display_timezone', 'UTC'),
        ]);
    }
}
