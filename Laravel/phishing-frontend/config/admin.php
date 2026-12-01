<?php

return [

    /*
    |--------------------------------------------------------------------------
    | Administrator sessions
    |--------------------------------------------------------------------------
    |
    | An administrator who does nothing on the site for this many minutes is
    | signed out (App\Http\Middleware\EnforceAdminSession). Admin pages show a
    | countdown in the last minute. Administrators also never get a
    | "remember me" login: they sign in with their password each time.
    |
    | For a demonstration, set ADMIN_IDLE_MINUTES=1 in .env.
    |
    */

    'idle_minutes' => max(1, (int) env('ADMIN_IDLE_MINUTES', 15)),

];
