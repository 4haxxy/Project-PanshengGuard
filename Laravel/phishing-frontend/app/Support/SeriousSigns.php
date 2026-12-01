<?php

namespace App\Support;

/**
 * The warning signs that make an email dangerous whatever its words say.
 *
 * The text model reads words only. A high-severity finding in the email file
 * (a disguised attachment, a failed sender check, a picture-only email) or a
 * link that imitates a brand or that VirusTotal flags is serious on its own,
 * wherever the link was found: the text, a QR code or a PDF attachment.
 *
 * Shared by the website report and the Gmail extension's banner, so both
 * raise the same alarm for the same email.
 */
final class SeriousSigns
{
    /**
     * @param  array|null  $eml    the stored eml_report, or null for a text scan
     * @param  array       $intel  ThreatIntel::forScan()
     * @return array{eml: list<string>, links: list<string>, all: list<string>}
     */
    public static function for(?array $eml, array $intel): array
    {
        $fromFile = [];
        if ($eml) {
            foreach ($eml['findings'] ?? [] as $f) {
                if (($f['severity'] ?? '') === 'high') {
                    $fromFile[] = $f['text'];
                }
            }
            foreach ($eml['attachments'] ?? [] as $a) {
                foreach ($a['flags'] ?? [] as $f) {
                    if (($f['severity'] ?? '') === 'high') {
                        $fromFile[] = $a['filename'] . ': ' . $f['text'];
                    }
                }
            }
            $fromFile = array_values(array_unique($fromFile));
        }

        $fromLinks = [];
        foreach ($intel['links'] ?? [] as $link) {
            $where = !empty($link['via_qr']) ? ' (in a QR code)' : (!empty($link['via_pdf']) ? ' (inside ' . $link['via_pdf'] . ')' : '');
            if ($link['lookalike_of'] ?? null) {
                $fromLinks[] = "A link{$where} goes to {$link['host']}, which imitates {$link['lookalike_of']}.";
            } elseif (in_array($link['virustotal']['status'] ?? null, ['malicious', 'suspicious'], true)) {
                $fromLinks[] = "A link{$where} goes to {$link['host']}, which VirusTotal flags as {$link['virustotal']['status']}.";
            }
        }

        return [
            'eml' => $fromFile,
            'links' => $fromLinks,
            'all' => array_values(array_unique(array_merge($fromFile, $fromLinks))),
        ];
    }
}
