<?php

namespace App\Providers;

use App\Http\Middleware\EnforceAdminSession;
use App\Models\User;
use Illuminate\Auth\Events\Login;
use Illuminate\Pagination\Paginator;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Cookie;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\ServiceProvider;

class AppServiceProvider extends ServiceProvider
{
    /**
     * Register any application services.
     */
    public function register(): void
    {
        //
    }

    /**
     * Bootstrap any application services.
     */
    public function boot(): void
    {
        // Page links styled with the site's own .pagination classes in app.css.
        Paginator::defaultView('partials.pagination');

        // An administrator never keeps a "remember me" login, whether they
        // ticked the box or signed in with Google (which always remembers):
        // the cookie the guard has just queued is replaced by one that deletes
        // it. Their idle timer also starts from this sign-in.
        Event::listen(Login::class, function (Login $event) {
            if ($event->guard !== 'web' || !$event->user instanceof User || !$event->user->isAdmin()) {
                return;
            }

            if ($event->remember) {
                Cookie::queue(Cookie::forget(Auth::guard('web')->getRecallerName()));
            }

            if (request()->hasSession()) {
                request()->session()->put(EnforceAdminSession::KEY, now()->getTimestamp());
            }
        });
    }
}
