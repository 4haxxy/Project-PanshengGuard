<?php

namespace App\Http\Controllers\Admin;

use App\Http\Controllers\Controller;
use App\Models\AdminAuditLog;
use App\Models\User;
use App\Services\AdminAudit;
use App\Services\EvidenceLedger;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;

class UserController extends Controller
{
    public function index(Request $request)
    {
        $q = trim((string) $request->query('q', ''));

        $users = User::query()
            ->withCount('scans')
            ->withMax('scans', 'created_at')
            ->when($q !== '', function ($query) use ($q) {
                $like = '%' . addcslashes($q, '%_\\') . '%';
                $query->where(fn ($w) => $w->where('name', 'like', $like)->orWhere('email', 'like', $like));
            })
            ->orderByDesc('is_admin')
            ->orderBy('id')
            ->paginate(25)
            ->withQueryString();

        return view('admin.users.index', [
            'users' => $users,
            'q' => $q,
            'tz' => config('app.display_timezone', 'UTC'),
        ]);
    }

    public function revokeToken(Request $request, User $user, AdminAudit $audit): RedirectResponse
    {
        if (!$user->hasApiToken()) {
            return back()->with('error', EvidenceLedger::actorLabel($user) . ' has no extension token.');
        }

        $user->revokeApiToken();
        $audit->record($request->user(), AdminAuditLog::TOKEN_REVOKED, 'user', $user->id, [
            'user' => EvidenceLedger::actorLabel($user),
        ], $request->ip());

        return back()->with('success', 'Extension token revoked. The extension stops working for ' . EvidenceLedger::actorLabel($user) . ' until they generate a new one.');
    }

    public function disable(Request $request, User $user, AdminAudit $audit): RedirectResponse
    {
        $data = $request->validate(['reason' => ['nullable', 'string', 'max:200']]);
        $name = EvidenceLedger::actorLabel($user);

        // Administrators are only changed from the command line, and nobody
        // can lock themselves out.
        if ($user->is($request->user()) || $user->isAdmin()) {
            return back()->with('error', 'Administrator accounts cannot be disabled here. Remove admin rights first with: php artisan pansheng:admin <email> --revoke');
        }
        if ($user->isDisabled()) {
            return back()->with('error', "{$name} is already disabled.");
        }

        $user->forceFill(['disabled_at' => now()])->save();

        // End open sessions straight away. EnsureAccountIsActive would sign
        // them out on their next request anyway.
        if (config('session.driver') === 'database') {
            DB::table(config('session.table', 'sessions'))->where('user_id', $user->id)->delete();
        }

        $audit->record($request->user(), AdminAuditLog::USER_DISABLED, 'user', $user->id, [
            'user' => $name,
            'reason' => trim((string) ($data['reason'] ?? '')),
        ], $request->ip());

        return back()->with('success', "{$name} is disabled: signed out everywhere, and cannot sign in or use the extension.");
    }

    public function enable(Request $request, User $user, AdminAudit $audit): RedirectResponse
    {
        $name = EvidenceLedger::actorLabel($user);

        if (!$user->isDisabled()) {
            return back()->with('error', "{$name} is not disabled.");
        }

        $user->forceFill(['disabled_at' => null])->save();
        $audit->record($request->user(), AdminAuditLog::USER_ENABLED, 'user', $user->id, [
            'user' => $name,
        ], $request->ip());

        return back()->with('success', "{$name} can sign in again.");
    }
}
