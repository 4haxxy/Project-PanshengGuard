<?php

namespace App\Http\Controllers\Admin;

use App\Http\Controllers\Controller;
use App\Services\ThreatIntel;

class ThreatController extends Controller
{
    public function index(ThreatIntel $threats)
    {
        return view('admin.threats', $threats->analyse() + [
            'tz' => config('app.display_timezone', 'UTC'),
            'similarity' => ThreatIntel::SIMILARITY,
            'activeDays' => ThreatIntel::ACTIVE_DAYS,
            'trendWeeks' => ThreatIntel::TREND_WEEKS,
        ]);
    }
}
