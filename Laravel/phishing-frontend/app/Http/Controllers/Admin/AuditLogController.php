<?php

namespace App\Http\Controllers\Admin;

use App\Http\Controllers\Controller;
use App\Models\AdminAuditLog;
use App\Services\AdminAudit;

class AuditLogController extends Controller
{
    public function index(AdminAudit $audit)
    {
        return view('admin.audit', [
            'entries' => AdminAuditLog::latest('sequence')->paginate(30),
            'verification' => $audit->verify(),
            'tz' => config('app.display_timezone', 'UTC'),
        ]);
    }
}
