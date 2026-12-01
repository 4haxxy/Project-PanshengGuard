<?php

namespace App\Support;

use Illuminate\Support\Str;

/**
 * The warning a user can share on WhatsApp after a scan, in Malay or English.
 *
 * Written for a family group chat: what the email is, how sure PanshengGuard
 * is, the few warning signs that matter, and what to do. Domains are
 * "defanged" (example[.]com), as security teams write them, so nobody in the
 * chat opens one by tapping it. The subject is masked like the stored
 * excerpt, and the user sees and can edit the text before it goes anywhere.
 */
class ShareMessage
{
    public const MAX_SIGNS = 5;

    private const TECHNIQUES = [
        'ms' => [
            'urgency' => 'Mendesak anda bertindak segera',
            'authority' => 'Menyamar sebagai bank, kerajaan atau pihak berkuasa',
            'fear' => 'Menakut-nakutkan (akaun disekat, denda atau tindakan undang-undang)',
            'scarcity' => 'Tawaran terhad atau "peluang terakhir"',
        ],
        'en' => [
            'urgency' => 'Pressures you to act immediately',
            'authority' => 'Pretends to be a bank, government body or other authority',
            'fear' => 'Threatens suspension, fines or legal action',
            'scarcity' => 'Limited-time offer or "last chance"',
        ],
    ];

    private const SEVERITY_MS = ['None' => 'Tiada', 'Low' => 'Rendah', 'Medium' => 'Sederhana', 'High' => 'Tinggi', 'Critical' => 'Kritikal'];

    /**
     * Gather what the message needs from a report's data.
     *
     * @param  array|null  $intel  ThreatIntel::forScan()
     * @param  array|null  $eml    the scan's eml_report
     * @param  list<string>  $fileWarnings  serious warning signs: the .eml checks and dangerous links
     */
    public static function facts(
        bool $isPhishing,
        float $score,
        string $severity,
        ?string $emailText,
        array $techniques,
        ?array $intel,
        ?array $eml,
        array $fileWarnings,
        array $urlResults = [],
    ): array {
        $lookalikes = [];
        $flagged = [];
        foreach ($intel['links'] ?? [] as $link) {
            if ($link['lookalike_of'] ?? null) {
                $lookalikes[$link['host']] = $link['lookalike_of'];
            }
            if (in_array($link['virustotal']['status'] ?? null, ['malicious', 'suspicious'], true)) {
                $flagged[] = $link['host'];
            }
        }
        if (!$intel) {
            foreach ($urlResults as $result) {
                if (in_array($result['status'] ?? null, ['malicious', 'suspicious'], true)) {
                    $flagged[] = BrandDetector::normaliseHost(parse_url((string) ($result['url'] ?? ''), PHP_URL_HOST));
                }
            }
        }

        $failed = array_filter(['spf', 'dkim', 'dmarc'], fn ($k) => in_array($eml['auth'][$k] ?? null, ['fail', 'softfail', 'permerror'], true));

        return [
            'phishing' => $isPhishing,
            'suspicious' => !$isPhishing && $fileWarnings !== [],
            'score' => number_format($score, 1),
            'severity' => $severity,
            'subject' => self::subject($emailText),
            'techniques' => array_values(array_intersect(['urgency', 'authority', 'fear', 'scarcity'], $techniques)),
            'lookalikes' => $lookalikes,
            'flagged' => array_values(array_unique(array_filter($flagged))),
            'qr_hosts' => array_values(array_filter(array_column(array_filter($eml['qr_codes'] ?? [], fn ($q) => ($q['kind'] ?? '') === 'link'), 'host'))),
            'attachments' => array_values(array_map(fn ($a) => $a['filename'], array_filter(
                $eml['attachments'] ?? [],
                fn ($a) => collect($a['flags'] ?? [])->contains('severity', 'high')
                    || in_array($a['virustotal']['status'] ?? null, ['malicious', 'suspicious'], true),
            ))),
            'sender_failed' => array_map('strtoupper', array_values($failed)),
            'image_heavy' => collect($eml['findings'] ?? [])->contains('code', 'image_heavy'),
        ];
    }

    public static function build(array $facts, string $lang = 'ms'): string
    {
        $ms = $lang === 'ms';
        $site = rtrim((string) config('app.url'), '/');
        $quote = $facts['subject'] ? '"' . $facts['subject'] . '"' : null;

        if (!$facts['phishing'] && !$facts['suspicious']) {
            return implode("\n", array_filter([
                $ms ? '✅ PanshengGuard: email ini kelihatan selamat' : '✅ PanshengGuard: this email looks legitimate',
                $quote,
                '',
                ($ms ? 'Skor phishing: ' : 'Phishing score: ') . $facts['score'] . '/10',
                $ms
                    ? 'Tiada tanda bahaya ditemui. Tetap berhati-hati: jangan beri kata laluan atau TAC kepada sesiapa.'
                    : 'No warning signs found. Still, never give anyone your password or TAC.',
                '',
                ($ms ? 'Disemak dengan PanshengGuard: ' : 'Checked with PanshengGuard: ') . $site,
            ], fn ($line) => $line !== null));
        }

        $signs = [];
        foreach ($facts['lookalikes'] as $host => $brand) {
            $signs[] = ($ms ? "Link menyamar {$brand}: " : "Link pretending to be {$brand}: ") . self::defang($host);
        }
        foreach (array_diff($facts['flagged'], array_keys($facts['lookalikes'])) as $host) {
            $signs[] = ($ms ? 'Link disenaraikan berbahaya oleh VirusTotal: ' : 'Link flagged as dangerous by VirusTotal: ') . self::defang($host);
        }
        foreach ($facts['qr_hosts'] as $host) {
            $signs[] = ($ms ? 'Kod QR dalam gambar membawa ke ' : 'A QR code in a picture leads to ') . self::defang($host);
        }
        if ($facts['sender_failed']) {
            $signs[] = $ms
                ? 'Pengirim gagal semakan ' . implode('/', $facts['sender_failed']) . ': bukan dari pengirim sebenar'
                : 'Sender failed ' . implode('/', $facts['sender_failed']) . ' checks: not who it claims to be';
        }
        if ($facts['attachments']) {
            // One line for all of them, so attachments cannot crowd out the rest.
            $names = implode(', ', array_slice($facts['attachments'], 0, 3));
            $more = count($facts['attachments']) > 3 ? ($ms ? ' dan lain-lain' : ' and more') : '';
            $signs[] = ($ms ? 'Lampiran berbahaya: ' : (count($facts['attachments']) > 1 ? 'Dangerous attachments: ' : 'Dangerous attachment: ')) . $names . $more;
        }
        if ($facts['image_heavy']) {
            $signs[] = $ms ? 'Hampir keseluruhan email ialah gambar, untuk mengelak penapis' : 'Almost all pictures, to get past filters';
        }
        foreach ($facts['techniques'] as $technique) {
            $signs[] = self::TECHNIQUES[$ms ? 'ms' : 'en'][$technique];
        }
        $signs = array_slice(array_values(array_unique($signs)), 0, self::MAX_SIGNS);

        $severity = $ms ? (self::SEVERITY_MS[$facts['severity']] ?? $facts['severity']) : $facts['severity'];

        $lines = [
            $facts['phishing']
                ? ($ms ? '⚠️ AMARAN: Email ini PHISHING (penipuan)' : '⚠️ WARNING: This email is PHISHING (a scam)')
                : ($ms ? '⚠️ AMARAN: Email ini mencurigakan' : '⚠️ WARNING: This email is suspicious'),
            $quote,
            '',
            ($ms ? 'Skor PanshengGuard: ' : 'PanshengGuard score: ') . "{$facts['score']}/10 ({$severity})",
        ];
        if ($signs) {
            $lines[] = $ms ? 'Tanda bahaya:' : 'Warning signs:';
            foreach ($signs as $sign) {
                $lines[] = '• ' . $sign;
            }
        }
        $lines[] = '';
        $lines[] = $ms
            ? 'Jangan klik link, jangan balas dan jangan bayar. Hubungi bank melalui app atau nombor rasmi mereka. Kalau dah tertipu, telefon NSRC 997 segera.'
            : 'Do not click the links, reply or pay. Contact your bank through its app or official number. If you have already been scammed, call NSRC at 997 at once.';
        $lines[] = '';
        $lines[] = ($ms ? 'Disemak dengan PanshengGuard: ' : 'Checked with PanshengGuard: ') . $site;

        return implode("\n", array_filter($lines, fn ($line) => $line !== null));
    }

    /** example.com -> example[.]com, so the domain is not a tappable link. */
    public static function defang(string $host): string
    {
        return str_replace('.', '[.]', $host);
    }

    /** First line of the email, without "Fwd:"/"Subject:", masked like the excerpt. */
    private static function subject(?string $text): ?string
    {
        foreach (preg_split('/\R/u', (string) $text) ?: [] as $line) {
            $line = trim(preg_replace('/^\s*(?:(?:fwd?|re|subject|subjek)\s*:\s*)+/iu', '', $line) ?? '');
            if ($line !== '') {
                // Mask first, then defang any domain in it, then shorten, so
                // neither a redaction nor a domain is cut in half.
                $line = PiiMasker::mask($line);
                $line = preg_replace_callback('~\b(?:[a-z0-9-]+\.)+[a-z]{2,}\b~i', fn ($m) => self::defang($m[0]), $line) ?? $line;

                return Str::limit($line, 90);
            }
        }

        return null;
    }
}
