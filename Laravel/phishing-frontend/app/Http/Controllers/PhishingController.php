<?php

namespace App\Http\Controllers;

use App\Services\PhishingAnalyzer;
use App\Services\ThreatIntel;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;

class PhishingController extends Controller
{
    public function __construct(private PhishingAnalyzer $analyzer)
    {
    }

    public function index()
    {
        return view('phishing.index');
    }

    public function analyze(Request $request, ThreatIntel $threats)
    {
        $request->validate([
            'email_text' => 'required|string|max:50000',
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

        $outcome = $this->analyzer->analyze(
            emailText: $request->input('email_text'),
            checkUrls: $request->boolean('check_urls', true),
            user: Auth::user(),
            clientId: $clientId,
            sessionId: $request->session()->getId(),
        );

        if (!$outcome['ok']) {
            return back()->with('error', $outcome['error'])->withInput();
        }

        // --- Mark guest scan as used ---
        if (!Auth::check()) {
            $request->session()->put('guest_scan_used', true);
        }

        return view('phishing.result', [
            'result' => $outcome['result'],
            'scan' => $outcome['scan'],
            'intel' => $threats->forScan($outcome['scan']),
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
