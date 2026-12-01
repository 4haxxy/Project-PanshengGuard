<?php

namespace App\Http\Controllers\Admin;

use App\Http\Controllers\Controller;
use App\Http\Middleware\EnforceAdminSession;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;

/**
 * Used by the countdown on admin pages (public/js/admin.js). A plain request
 * keeps the session alive; one with the X-Admin-Peek header only asks how long
 * is left. EnforceAdminSession has already signed out an expired session
 * before this runs, and answered 401.
 */
class SessionController extends Controller
{
    public function show(Request $request): JsonResponse
    {
        return response()->json([
            'remaining' => EnforceAdminSession::remaining($request),
            'limit' => EnforceAdminSession::idleSeconds(),
        ]);
    }
}
