<?php

namespace App\Http\Controllers;

use FilesystemIterator;
use Illuminate\View\View;
use RecursiveDirectoryIterator;
use RecursiveIteratorIterator;
use Symfony\Component\HttpFoundation\BinaryFileResponse;
use ZipArchive;

/**
 * The Gmail extension, packaged for visitors of the public site.
 *
 * It is not in the Chrome Web Store, so people install it with "Load
 * unpacked". The zip is built from the project's extension folder on every
 * download rather than kept as a file, so it can never fall behind the code.
 */
class ExtensionDownloadController extends Controller
{
    public function show(): View
    {
        $folder = $this->folder();

        return view('extension', [
            'version' => $folder ? $this->version($folder) : null,
        ]);
    }

    public function download(): BinaryFileResponse
    {
        $folder = $this->folder();
        abort_if(is_null($folder), 404);

        $zipPath = tempnam(sys_get_temp_dir(), 'pg-extension-');
        $zip = new ZipArchive();
        abort_unless($zip->open($zipPath, ZipArchive::CREATE | ZipArchive::OVERWRITE) === true, 500);

        $files = new RecursiveIteratorIterator(
            new RecursiveDirectoryIterator($folder, FilesystemIterator::SKIP_DOTS)
        );

        foreach ($files as $file) {
            $name = str_replace('\\', '/', substr($file->getPathname(), strlen($folder) + 1));

            // Only what Chrome runs: the README is developer notes, and
            // dotfiles are editor or OS leftovers.
            if (str_starts_with($file->getFilename(), '.') || str_ends_with(strtolower($name), '.md')) {
                continue;
            }

            // Files go at the root of the zip, so "Extract All" gives one
            // folder with manifest.json directly inside - the folder that
            // "Load unpacked" asks for.
            $zip->addFile($file->getPathname(), $name);
        }

        $zip->close();

        return response()
            ->download($zipPath, 'panshengguard-extension-' . $this->version($folder) . '.zip', [
                'Content-Type' => 'application/zip',
            ])
            ->deleteFileAfterSend();
    }

    /**
     * The extension folder, or null when this server does not have it.
     */
    private function folder(): ?string
    {
        $folder = realpath((string) config('services.extension.path'));

        return $folder && is_file($folder . DIRECTORY_SEPARATOR . 'manifest.json') ? $folder : null;
    }

    private function version(string $folder): string
    {
        $manifest = json_decode((string) file_get_contents($folder . DIRECTORY_SEPARATOR . 'manifest.json'), true);

        return is_array($manifest) && is_string($manifest['version'] ?? null) ? $manifest['version'] : 'latest';
    }
}
