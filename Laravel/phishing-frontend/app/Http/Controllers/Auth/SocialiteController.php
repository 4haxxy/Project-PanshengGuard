<?php

namespace App\Http\Controllers\Auth;

use App\Http\Controllers\Controller;
use App\Models\Scan;
use App\Models\User;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\DB;
use Laravel\Socialite\Facades\Socialite;
use Laravel\Socialite\Two\InvalidStateException;

class SocialiteController extends Controller
{
    public function redirectToGoogle()
    {
        return Socialite::driver('google')->redirect();
    }

    public function handleGoogleCallback(Request $request)
    {
        // The OAuth state is checked (no ->stateless()), which ties the
        // callback to the browser that started the sign-in. Without it anyone
        // could send a victim a callback link carrying the attacker's own
        // Google code, sign them into the attacker's account, and collect
        // whatever they scan next - starting with the guest scan linked below.
        //
        // The state lives in the session, so sign-in has to start and finish
        // on the same host: open the site at the host GOOGLE_REDIRECT_URI uses
        // (127.0.0.1 and localhost do not share cookies).
        try {
            $googleUser = Socialite::driver('google')->user();
        } catch (InvalidStateException) {
            return redirect()
                ->route('login')
                ->with('error', 'Google sign-in expired or was started from a different address. Please try again.');
        }

        $user = User::where('google_id', $googleUser->getId())
            ->orWhere('email', $googleUser->getEmail())
            ->first();

        $notice = null;

        if ($user) {
            // Existing user (registered by email before) — link their Google ID if missing
            if (!$user->google_id) {
                // Registration never asks anyone to prove they own the address,
                // so whoever set this account's password may not be the person
                // Google has just vouched for: an attacker can register someone
                // else's email first and wait for them to sign in with Google.
                // Google's proof wins - the old password, extension token and
                // every open session go, so only the verified owner has access.
                if (is_null($user->email_verified_at)) {
                    $user->forceFill([
                        'password' => null,
                        'remember_token' => null,
                        'api_token' => null,
                        'api_token_created_at' => null,
                    ]);

                    if (config('session.driver') === 'database') {
                        DB::table(config('session.table', 'sessions'))
                            ->where('user_id', $user->id)
                            ->delete();
                    }

                    $notice = 'Signed in with Google. This account\'s email had never been verified, so its old password and extension token were cleared — keep using Google to sign in, or set a new password with "Forgot password".';
                }

                $user->forceFill([
                    'google_id' => $googleUser->getId(),
                    'avatar' => $googleUser->getAvatar(),
                    'email_verified_at' => $user->email_verified_at ?? now(),
                ])->save();
            }
        } else {
            // forceCreate: email_verified_at is not mass assignable, so a plain
            // create() silently dropped it.
            $user = User::forceCreate([
                'name' => $googleUser->getName(),
                'email' => $googleUser->getEmail(),
                'google_id' => $googleUser->getId(),
                'avatar' => $googleUser->getAvatar(),
                // No password: a random one would be a password nobody knows,
                // and the profile page would ask for it before changing the
                // password or deleting the account. Null also makes the page
                // show "Managed by your Google account" instead.
                'password' => null,
                'email_verified_at' => now(), // Google already verified this email
            ]);
        }

        // --- Link any guest scan from this session to the account ---
        Scan::where('session_id', $request->session()->getId())
            ->whereNull('user_id')
            ->update(['user_id' => $user->id]);

        Auth::login($user, remember: true);

        $redirect = redirect()->intended(route('dashboard', absolute: false));

        return $notice ? $redirect->with('success', $notice) : $redirect;
    }
}
