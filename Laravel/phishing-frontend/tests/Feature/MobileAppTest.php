<?php

namespace Tests\Feature;

use Tests\TestCase;

class MobileAppTest extends TestCase
{
    public function test_pages_link_the_app_manifest(): void
    {
        $this->get('/')
            ->assertOk()
            ->assertSee('rel="manifest"', false);
    }

    public function test_manifest_is_installable_and_a_share_target(): void
    {
        $manifest = json_decode(file_get_contents(public_path('manifest.json')), true);

        $this->assertSame('standalone', $manifest['display']);
        $this->assertSame('/', $manifest['start_url']);

        foreach ($manifest['icons'] as $icon) {
            // The src carries a cache-busting "?v=" that is not part of the file name.
            $this->assertFileExists(public_path(ltrim(parse_url($icon['src'], PHP_URL_PATH), '/')));
        }
        $sizes = array_column($manifest['icons'], 'sizes');
        $this->assertContains('192x192', $sizes);
        $this->assertContains('512x512', $sizes);

        $this->assertSame('/share', $manifest['share_target']['action']);
        $this->assertSame('POST', $manifest['share_target']['method']);
    }

    public function test_shared_email_fills_the_scanner(): void
    {
        $this
            ->post('/share', [
                'title' => 'Urgent: verify your account',
                'text' => 'Dear customer, log in at https://mbb-verify.example/login now.',
                'url' => 'https://mbb-verify.example/login',
            ])
            ->assertRedirect(route('home') . '#scanner')
            // Subject first; the link is not repeated because the text has it.
            ->assertSessionHasInput('email_text', "Urgent: verify your account\n\nDear customer, log in at https://mbb-verify.example/login now.");
    }

    public function test_shared_text_is_cut_to_the_scanner_limit(): void
    {
        $this
            ->post('/share', ['text' => str_repeat('a', 60000)])
            ->assertSessionHasInput('email_text', str_repeat('a', 50000));
    }

    public function test_phone_page_is_public(): void
    {
        $this->get('/app')
            ->assertOk()
            ->assertSee('Add to Home Screen');
    }
}
