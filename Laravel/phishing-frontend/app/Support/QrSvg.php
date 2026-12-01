<?php

namespace App\Support;

use chillerlan\QRCode\Common\EccLevel;
use chillerlan\QRCode\QRCode;
use chillerlan\QRCode\QROptions;

/**
 * QR codes as plain SVG: one path of square modules.
 *
 * Drawn by hand from the library's matrix rather than with its image
 * outputs, because those need the GD extension, which the Docker image does
 * not have, and dompdf's SVG support is limited. A single path of unit
 * squares renders the same in browsers and in dompdf.
 */
class QrSvg
{
    public static function make(string $data, int $pixels = 160): string
    {
        $options = new QROptions([
            'eccLevel' => EccLevel::M,
            'addQuietzone' => true,
            'quietzoneSize' => 2,
        ]);

        $matrix = (new QRCode($options))->addByteSegment($data)->getQRMatrix();
        $size = $matrix->getSize();

        // Coordinates are drawn at the final size instead of being scaled with
        // a viewBox: dompdf ignores viewBox scaling and would draw each module
        // one unit wide, giving a QR code too small to scan.
        $m = max(1, intdiv($pixels, $size));
        $full = $size * $m;

        // Each run of dark modules in a row becomes one rectangle. Drawing
        // modules one by one leaves hairline seams between neighbours at some
        // print and screen resolutions, which is enough to stop a scanner.
        $path = '';
        for ($y = 0; $y < $size; $y++) {
            $x = 0;
            while ($x < $size) {
                if (!$matrix->check($x, $y)) {
                    $x++;
                    continue;
                }
                $start = $x;
                while ($x < $size && $matrix->check($x, $y)) {
                    $x++;
                }
                $w = ($x - $start) * $m;
                $path .= 'M' . ($start * $m) . ' ' . ($y * $m) . "h{$w}v{$m}h-{$w}z";
            }
        }

        return sprintf(
            '<svg xmlns="http://www.w3.org/2000/svg" width="%1$d" height="%1$d" viewBox="0 0 %1$d %1$d" shape-rendering="crispEdges">'
            . '<rect width="%1$d" height="%1$d" fill="#ffffff"/><path fill="#000000" d="%2$s"/></svg>',
            $full,
            $path,
        );
    }

    public static function dataUri(string $data, int $pixels = 160): string
    {
        return 'data:image/svg+xml;base64,' . base64_encode(self::make($data, $pixels));
    }
}
