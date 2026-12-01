<?php

namespace App\Http\Controllers;

use App\Services\PhishingAnalyzer;
use App\Services\ThreatIntel;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;

class PhishingController extends Controller
{
    /** Largest .eml file accepted, in kilobytes (the API's limit is 10 MB). */
    public const EML_MAX_KB = 10240;

    public function __construct(private PhishingAnalyzer $analyzer)
    {
    }

    public function index()
    {
        return view('phishing.index');
    }

    public function analyze(Request $request, ThreatIntel $threats)
    {
        // Pasted text, or the original email as an .eml file. A file wins
        // when both arrive: it holds everything the text does and more.
        $request->validate([
            'email_text' => ['required_without:eml_file', 'nullable', 'string', 'max:50000'],
            'eml_file' => ['required_without:email_text', 'nullable', 'file', 'max:' . self::EML_MAX_KB, 'extensions:eml'],
        ], [
            'email_text.required_without' => 'Paste an email, or upload it as an .eml file.',
            'eml_file.extensions' => 'Upload the email as an .eml file. In Gmail: open the email, then ⋮ More, then Download message.',
            'eml_file.max' => 'The email file must be 10 MB or smaller.',
            'eml_file.uploaded' => 'The email file could not be uploaded. It must be 10 MB or smaller.',
        ]);

        // --- Guest scan limit: one free scan per session, unlimited once logged in ---
        if (!Auth::check() && $request->session()->get('guest_scan_used', false)) {
            return redirect()
                ->route('register')
                ->with('error', "You've used your free scan. Create an account to keep scanning and see your history.");
        }

        // The Python API is called server-side, so from its point of view every
        // request in the application shares one IP address. Name the account (or
        // guest session) we are acting for, so its rate limit applies per user
        // instead of throttling the whole application at once.
        $clientId = Auth::check()
            ? 'user:' . Auth::id()
            : 'guest:' . $request->session()->getId();

        $file = $request->file('eml_file');

        $outcome = $file
            ? $this->analyzer->analyzeEml(
                raw: (string) file_get_contents($file->getRealPath()),
                checkUrls: $request->boolean('check_urls', true),
                user: Auth::user(),
                clientId: $clientId,
                sessionId: $request->session()->getId(),
            )
            : $this->analyzer->analyze(
                emailText: $request->input('email_text'),
                checkUrls: $request->boolean('check_urls', true),
                user: Auth::user(),
                clientId: $clientId,
                sessionId: $request->session()->getId(),
            );

        if (!$outcome['ok']) {
            return back()->with('error', $outcome['error'])->withInput($request->except('eml_file'));
        }

        // --- Mark guest scan as used ---
        if (!Auth::check()) {
            $request->session()->put('guest_scan_used', true);
        }

        return view('phishing.result', [
            'result' => $outcome['result'],
            'scan' => $outcome['scan'],
            'intel' => $threats->forScan($outcome['scan']),
            // What the email panel shows: the subject and readable body for a
            // file, the pasted text otherwise.
            'emailText' => $file
                ? (string) ($outcome['result']['analysed_text'] ?? '')
                : trim((string) $request->input('email_text', '')),
            'eml' => $outcome['scan']->eml_report,
        ]);
    }

    /**
     * Where Android delivers text shared into the installed app (share_target
     * in public/manifest.json) - usually an email selected in the Gmail app.
     *
     * It only fills the scanner; the person still presses Analyze. So a page
     * elsewhere gains nothing by posting here, which is why this route can
     * skip the CSRF check - a share sheet has no token to send.
     */
    public function share(Request $request)
    {
        $request->validate([
            'title' => 'nullable|string',
            'text' => 'nullable|string',
            'url' => 'nullable|string',
        ]);

        $title = trim((string) $request->input('title'));
        $text = trim((string) $request->input('text'));
        $url = trim((string) $request->input('url'));

        // Apps fill these differently: Gmail sends the selection as text, some
        // apps add the subject as title, and a browser shares a page as title
        // plus url. Keep each piece once, subject line first as the scanner asks.
        $parts = [];
        if ($title !== '' && !str_starts_with($text, $title)) {
            $parts[] = $title;
        }
        if ($text !== '') {
            $parts[] = $text;
        }
        if ($url !== '' && !str_contains($text, $url)) {
            $parts[] = $url;
        }

        return redirect()
            ->to(route('home') . '#scanner')
            ->withInput(['email_text' => mb_substr(implode("\n\n", $parts), 0, 50000)]);
    }
}
