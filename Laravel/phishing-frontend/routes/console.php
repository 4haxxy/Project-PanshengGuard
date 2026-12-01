<?php

use App\Models\AdminAuditLog;
use App\Models\User;
use App\Services\AdminAudit;
use App\Services\EvidenceLedger;
use Illuminate\Foundation\Inspiring;
use Illuminate\Support\Facades\Artisan;

Artisan::command('inspire', function () {
    $this->comment(Inspiring::quote());
})->purpose('Display an inspiring quote');

// Admin rights are only ever granted here, by someone with access to the
// server, never from a page on the site.
Artisan::command('pansheng:admin {email : Email address of the account} {--revoke : Remove admin rights instead}', function (AdminAudit $audit) {
    $user = User::where('email', $this->argument('email'))->first();

    if (!$user) {
        $this->error('No account uses that email address.');

        return 1;
    }

    $grant = !$this->option('revoke');
    $name = EvidenceLedger::actorLabel($user);

    if ($user->isAdmin() === $grant) {
        $this->info($grant ? "{$name} is already an administrator." : "{$name} is not an administrator.");

        return 0;
    }

    $user->forceFill(['is_admin' => $grant])->save();
    $audit->record(null, $grant ? AdminAuditLog::ADMIN_GRANTED : AdminAuditLog::ADMIN_REVOKED, 'user', $user->id, ['user' => $name]);

    $this->info($grant
        ? "{$name} is now an administrator. The Admin link appears in the menu after they reload the page."
        : "{$name} is no longer an administrator.");

    return 0;
})->purpose('Give an account admin rights, or take them away with --revoke');
