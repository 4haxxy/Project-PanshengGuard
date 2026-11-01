<?php

namespace Tests\Feature;

use Tests\TestCase;
use ZipArchive;

class ExtensionDownloadTest extends TestCase
{
    public function test_install_page_links_to_the_download(): void
    {
        $this->get('/extension')
            ->assertOk()
            ->assertSee('Load unpacked')
            ->assertSee(route('extension.download'), false);
    }

    public function test_download_is_a_zip_chrome_can_load(): void
    {
        $manifest = json_decode(file_get_contents(config('services.extension.path') . '/manifest.json'), true);

        $response = $this->get('/extension/download');

        $response->assertOk()->assertDownload("panshengguard-extension-{$manifest['version']}.zip");

        $path = $response->baseResponse->getFile()->getPathname();
        $zip = new ZipArchive();
        $this->assertTrue($zip->open($path) === true);

        // "Load unpacked" wants the folder that holds manifest.json, so it
        // has to sit at the root rather than inside a subfolder.
        $this->assertNotFalse($zip->locateName('manifest.json'));
        $this->assertNotFalse($zip->locateName('background.js'));
        $this->assertFalse($zip->locateName('README.md'));

        // A downloaded copy should reach the public site without any setup.
        $this->assertStringContainsString("apiBase: 'https://pansheng.my'", $zip->getFromName('background.js'));

        $zip->close();
        unlink($path);
    }

    public function test_download_is_missing_when_the_server_has_no_extension_folder(): void
    {
        config(['services.extension.path' => base_path('no-such-folder')]);

        $this->get('/extension/download')->assertNotFound();
        $this->get('/extension')->assertOk()->assertSee('not available on this server');
    }
}
