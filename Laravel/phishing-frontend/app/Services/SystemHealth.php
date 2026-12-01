<?php

namespace App\Services;

use App\Models\AdminAuditLog;
use App\Models\CustodyEvent;
use App\Models\Scan;
use App\Models\User;
use Carbon\CarbonImmutable;
use Illuminate\Http\Client\ConnectionException;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Http;

/**
 * What the admin overview shows about the running system: is the detection
 * API up, is VirusTotal answering, how big is the database.
 *
 * VirusTotal is judged from the link checks recent scans recorded rather than
 * by calling it here: the free tier allows four requests a minute, and an
 * admin page reload should not use them up.
 */
class SystemHealth
{
    public const API_TIMEOUT = 3;

    /** Recent link checks looked at to judge VirusTotal. */
    public const VT_SAMPLE = 10;

    public function check(): array
    {
        $api = $this->api();

        return [
            'api' => $api,
            'virustotal' => $this->virustotal($api['virustotal_configured'] ?? null),
            'database' => $this->database(),
            'app' => [
                'php' => PHP_VERSION,
                'laravel' => app()->version(),
                'env' => app()->environment(),
                'debug' => (bool) config('app.debug'),
                'timezone' => config('app.display_timezone', 'UTC'),
                'disk_free' => @disk_free_space(base_path()) ?: null,
            ],
        ];
    }

    private function api(): array
    {
        $url = rtrim((string) config('services.phishing_api.url'), '/');
        $started = hrtime(true);

        try {
            $response = Http::timeout(self::API_TIMEOUT)
                ->connectTimeout(self::API_TIMEOUT)
                ->acceptJson()
                ->get("{$url}/api/health");
        } catch (ConnectionException) {
            return ['state' => 'bad', 'online' => false, 'detail' => 'Not reachable at ' . $url];
        }

        $ms = (int) round((hrtime(true) - $started) / 1e6);
        $body = $response->json();

        if ($response->failed() || !is_array($body) || ($body['status'] ?? null) !== 'ok') {
            return ['state' => 'bad', 'online' => false, 'latency_ms' => $ms, 'detail' => 'Answered HTTP ' . $response->status()];
        }

        $loaded = (bool) ($body['model_loaded'] ?? false);

        return [
            'state' => $loaded ? 'ok' : 'bad',
            'online' => true,
            'latency_ms' => $ms,
            'detail' => $loaded ? "Online, answered in {$ms} ms" : 'Online, but the model is not loaded',
            'model' => $body['model'] ?? null,
            'features' => $body['features'] ?? null,
            'threshold' => $body['threshold'] ?? null,
            'dataset' => $body['dataset'] ?? null,
            'trained_at' => isset($body['trained_at']) ? CarbonImmutable::parse($body['trained_at']) : null,
            // null when the API is older than this field
            'virustotal_configured' => $body['virustotal_configured'] ?? null,
        ];
    }

    private function virustotal(?bool $configured): array
    {
        // Latest scans that had links to check, newest first.
        $checks = Scan::latest('id')
            ->limit(200)
            ->get(['id', 'url_results', 'created_at'])
            ->filter(fn (Scan $scan) => !empty($scan->url_results))
            ->take(self::VT_SAMPLE)
            ->values();

        $results = $checks->flatMap(fn (Scan $scan) => $scan->url_results);
        $failed = $results->where('status', 'error')->count();
        $answered = $results->count() - $failed;
        $last = $checks->first();
        $lastOk = $last && collect($last->url_results)->contains(fn ($r) => ($r['status'] ?? 'error') !== 'error');

        [$state, $detail] = match (true) {
            $configured === false => ['bad', 'No API key set. Add VIRUSTOTAL_API_KEY to Piton/.env and restart the API.'],
            $results->isEmpty() => ['unknown', 'No link checks recorded yet.'],
            $lastOk => ['ok', 'The latest link check got an answer.'],
            $answered === 0 => ['bad', 'None of the recent link checks got an answer. Check the key, the quota and the network.'],
            default => ['warn', 'The latest link check got no answer, probably the free quota (4 a minute).'],
        };

        return [
            'state' => $state,
            'detail' => $detail,
            'configured' => $configured,
            'sample' => $results->count(),
            'answered' => $answered,
            'last_at' => $last?->created_at,
        ];
    }

    private function database(): array
    {
        $driver = DB::connection()->getDriverName();
        $size = null;

        if ($driver === 'sqlite') {
            $path = (string) config('database.connections.sqlite.database');
            $size = $path !== ':memory:' && is_file($path) ? filesize($path) : null;
        }

        return [
            'driver' => $driver,
            'size' => $size,
            'users' => User::count(),
            'scans' => Scan::count(),
            'custody_events' => CustodyEvent::count(),
            'audit_entries' => AdminAuditLog::count(),
        ];
    }
}
