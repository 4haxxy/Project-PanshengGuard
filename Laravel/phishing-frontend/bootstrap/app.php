<?php

use Illuminate\Foundation\Application;
use Illuminate\Foundation\Configuration\Exceptions;
use Illuminate\Foundation\Configuration\Middleware;

return Application::configure(basePath: dirname(__DIR__))
    ->withRouting(
        web: __DIR__.'/../routes/web.php',
        api: __DIR__.'/../routes/api.php',
        apiPrefix: 'api',
        commands: __DIR__.'/../routes/console.php',
        health: '/up',
    )
    ->withMiddleware(function (Middleware $middleware): void {
        // Behind the Cloudflare tunnel the app receives plain HTTP from the
        // tunnel container while visitors use HTTPS. Trusting the forwarded
        // headers makes Laravel build https:// links and assets, otherwise
        // browsers block the stylesheet and scripts as mixed content.
        $middleware->trustProxies(at: '*');

        // Android posts text shared into the installed app to /share, and a
        // share sheet has no CSRF token. The route only pre-fills the scanner.
        $middleware->validateCsrfTokens(except: ['share']);

        // The browser extension calls from a chrome-extension:// origin, so
        // the API routes need CORS. Web routes deliberately do not - nothing
        // outside the site should be posting to them.
        $middleware->api(prepend: [
            \Illuminate\Http\Middleware\HandleCors::class,
        ]);

        // A disabled account is signed out on its next request, including
        // sessions that were already open when an administrator disabled it.
        // Administrators are also signed out after a spell of inactivity, and
        // never through a "remember me" cookie.
        $middleware->web(append: [
            \App\Http\Middleware\EnsureAccountIsActive::class,
            \App\Http\Middleware\EnforceAdminSession::class,
        ]);

        $middleware->alias([
            'admin' => \App\Http\Middleware\EnsureUserIsAdmin::class,
        ]);
    })
    ->withExceptions(function (Exceptions $exceptions): void {
        // API routes must answer with JSON even when something fails. By
        // default a failed validation redirects back to the previous page,
        // which the extension receives as an opaque 302 towards an HTML login
        // screen rather than a readable reason.
        $exceptions->shouldRenderJsonWhen(
            fn ($request, $e) => $request->is('api/*') || $request->expectsJson()
        );
    })->create();
