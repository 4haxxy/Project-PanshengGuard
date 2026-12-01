<?php

namespace App\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;
use Symfony\Component\HttpFoundation\Response;

/**
 * Signs out an account an administrator has disabled.
 *
 * Runs on every web request rather than only at sign-in, so it also ends
 * sessions that were already open and "remember me" logins, whichever way the
 * user signed in (password or Google).
 */
class EnsureAccountIsActive
{
    public function handle(Request $request, Closure $next): Response
    {
        $user = $request->user();

        if ($user && $user->isDisabled()) {
            Auth::guard('web')->logout();
            $request->session()->invalidate();
            $request->session()->regenerateToken();

            return redirect()->route('login')->withErrors([
                'email' => 'This account has been disabled by an administrator.',
            ]);
        }

        return $next($request);
    }
}
