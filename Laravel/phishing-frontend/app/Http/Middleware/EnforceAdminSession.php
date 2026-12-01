<?php

namespace App\Http\Middleware;

use App\Models\AdminAuditLog;
use App\Models\User;
use App\Services\AdminAudit;
use App\Services\EvidenceLedger;
use Closure;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\MessageBag;
use Illuminate\Support\ViewErrorBag;
use Symfony\Component\HttpFoundation\Response;

/**
 * Shorter, stricter sessions for administrators.
 *
 *  - Signed out after config('admin.idle_minutes') without a request. The
 *    admin pages ping the server while someone is actually using them, so
 *    reading a long page does not count as idle.
 *  - Never signed in by a "remember me" cookie. AppServiceProvider already
 *    drops that cookie when an administrator signs in; this refuses one that
 *    exists anyway (for example from before the account became an admin).
 *
 * Runs on every web request, not only admin pages, because an administrator's
 * session reaches the admin panel from anywhere on the site. Other accounts
 * pass straight through. Every automatic sign-out goes into the audit log.
 */
class EnforceAdminSession
{
    /** Session key holding the time of the administrator's last request. */
    public const KEY = 'admin.last_activity';

    /** Header of a request that asks how long is left without counting as activity. */
    public const PEEK_HEADER = 'X-Admin-Peek';

    public function __construct(private AdminAudit $audit)
    {
    }

    public static function idleSeconds(): int
    {
        return (int) config('admin.idle_minutes', 15) * 60;
    }

    /** Seconds left before the session in $request times out. */
    public static function remaining(Request $request): int
    {
        $last = (int) $request->session()->get(self::KEY, now()->getTimestamp());

        return max(0, self::idleSeconds() - (now()->getTimestamp() - $last));
    }

    public function handle(Request $request, Closure $next): Response
    {
        $user = $request->user();

        if (!$user instanceof User || !$user->isAdmin() || !$request->hasSession()) {
            return $next($request);
        }

        if (Auth::guard('web')->viaRemember()) {
            return $this->signOut($request, $user, 'Remember-me cookie refused',
                'Administrators sign in with their password each time. "Remember me" does not apply to admin accounts.');
        }

        $session = $request->session();
        $last = $session->get(self::KEY);

        if ($last !== null && now()->getTimestamp() - (int) $last >= self::idleSeconds()) {
            $minutes = (int) config('admin.idle_minutes', 15);

            return $this->signOut($request, $user, "No activity for {$minutes} minute" . ($minutes === 1 ? '' : 's'),
                "For security, administrators are signed out after {$minutes} minute" . ($minutes === 1 ? '' : 's') . ' without activity. Sign in again to continue.');
        }

        // Asking how long is left is not activity, or the countdown would
        // keep itself alive.
        if ($last === null || !$request->headers->has(self::PEEK_HEADER)) {
            $session->put(self::KEY, now()->getTimestamp());
        }

        return $next($request);
    }

    private function signOut(Request $request, User $user, string $reason, string $message): Response
    {
        $this->audit->record($user, AdminAuditLog::SESSION_ENDED, 'user', $user->id, [
            'user' => EvidenceLedger::actorLabel($user),
            'reason' => $reason,
        ], $request->ip());

        Auth::guard('web')->logout();
        $request->session()->invalidate();
        $request->session()->regenerateToken();

        $errors = (new ViewErrorBag)->put('default', new MessageBag(['email' => [$message]]));

        // The countdown on an admin page asks with fetch(); tell it where to
        // go, and come back to the page it was on after signing in again.
        if ($request->expectsJson()) {
            $referer = (string) $request->headers->get('referer');
            $request->session()->put('url.intended', str_starts_with($referer, url('/')) ? $referer : route('admin.dashboard'));
            $request->session()->flash('errors', $errors);

            return response()->json(['signed_out' => true, 'message' => $message, 'login' => route('login')], 401);
        }

        $redirect = $request->isMethod('GET') ? redirect()->guest(route('login')) : redirect()->route('login');

        return $redirect->with('errors', $errors);
    }
}
