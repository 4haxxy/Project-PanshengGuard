<?php

namespace Tests\Feature;

use App\Models\User;
use App\Support\ShareMessage;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\Http;
use Tests\TestCase;

/** The "Warn your family" message and panel on a report. */
class ShareWarningTest extends TestCase
{
    use RefreshDatabase;

    private function facts(array $overrides = []): array
    {
        return array_merge(ShareMessage::facts(
            isPhishing: true,
            score: 9.8,
            severity: 'Critical',
            emailText: "Subject: URGENT verify john.tan@example.com at maybank2u-secure.com now\nDear customer",
            techniques: ['urgency', 'fear'],
            intel: ['links' => [
                ['host' => 'maybannk2u-secure.com', 'lookalike_of' => 'Maybank', 'virustotal' => null],
                ['host' => 'evil.example', 'lookalike_of' => null, 'virustotal' => ['status' => 'malicious']],
            ]],
            eml: null,
            fileWarnings: [],
        ), $overrides);
    }

    public function test_a_phishing_warning_names_the_danger_and_defangs_domains(): void
    {
        $ms = ShareMessage::build($this->facts(), 'ms');

        $this->assertStringStartsWith('⚠️ AMARAN: Email ini PHISHING (penipuan)', $ms);
        $this->assertStringContainsString('Skor PanshengGuard: 9.8/10 (Kritikal)', $ms);
        $this->assertStringContainsString('• Link menyamar Maybank: maybannk2u-secure[.]com', $ms);
        $this->assertStringContainsString('• Link disenaraikan berbahaya oleh VirusTotal: evil[.]example', $ms);
        $this->assertStringContainsString('• Mendesak anda bertindak segera', $ms);
        $this->assertStringContainsString('NSRC 997', $ms);
        // No tappable domain and no personal address anywhere in the message.
        $this->assertStringNotContainsString('maybannk2u-secure.com', $ms);
        $this->assertStringNotContainsString('maybank2u-secure.com', $ms);
        $this->assertStringNotContainsString('john.tan@example.com', $ms);
        $this->assertStringContainsString('"URGENT verify [EMAIL] at maybank2u-secure[.]com now"', $ms);

        $en = ShareMessage::build($this->facts(), 'en');
        $this->assertStringStartsWith('⚠️ WARNING: This email is PHISHING (a scam)', $en);
        $this->assertStringContainsString('Link pretending to be Maybank: maybannk2u-secure[.]com', $en);
    }

    public function test_warning_signs_are_capped(): void
    {
        $facts = $this->facts([
            'techniques' => ['urgency', 'authority', 'fear', 'scarcity'],
            'attachments' => ['Invoice.pdf.exe', 'Form.docm'],
            'sender_failed' => ['SPF', 'DMARC'],
        ]);

        $this->assertSame(ShareMessage::MAX_SIGNS, substr_count(ShareMessage::build($facts, 'ms'), "\n• "));
    }

    public function test_a_file_that_only_the_email_checks_flag_is_called_suspicious(): void
    {
        $facts = ShareMessage::facts(
            isPhishing: false,
            score: 0.0,
            severity: 'None',
            emailText: "Parcel on hold\n\nSee image.",
            techniques: [],
            intel: null,
            eml: [
                'auth' => ['spf' => 'fail', 'dkim' => null, 'dmarc' => 'fail'],
                'attachments' => [['filename' => 'Invoice.pdf.exe', 'flags' => [['severity' => 'high']], 'virustotal' => null]],
                'qr_codes' => [['kind' => 'link', 'host' => 'poslaju-redelivery.xyz']],
                'findings' => [['code' => 'image_heavy', 'severity' => 'high']],
            ],
            fileWarnings: ['Most of this email is pictures.'],
        );

        $ms = ShareMessage::build($facts, 'ms');
        $this->assertStringStartsWith('⚠️ AMARAN: Email ini mencurigakan', $ms);
        $this->assertStringContainsString('Kod QR dalam gambar membawa ke poslaju-redelivery[.]xyz', $ms);
        $this->assertStringContainsString('Lampiran berbahaya: Invoice.pdf.exe', $ms);
        $this->assertStringContainsString('Pengirim gagal semakan SPF/DMARC', $ms);
    }

    public function test_a_legitimate_result_is_shared_calmly(): void
    {
        $ms = ShareMessage::build($this->facts(['phishing' => false, 'score' => '0.4']), 'ms');

        $this->assertStringStartsWith('✅ PanshengGuard: email ini kelihatan selamat', $ms);
        $this->assertStringNotContainsString('AMARAN', $ms);
        $this->assertStringNotContainsString('Tanda bahaya', $ms);
    }

    public function test_the_report_puts_a_phishing_warning_first_and_a_safe_result_last(): void
    {
        $user = User::factory()->create();
        $response = fn (string $label, float $probability) => Http::fake(['*/api/analyze' => Http::response([
            'label' => $label, 'is_phishing' => $label === 'PHISHING', 'probability' => $probability,
            'sophistication_score' => 40.0, 'risk' => 'High Risk', 'techniques' => ['urgency' => ['now']],
            'url_results' => [], 'clean_tokens' => 'verify account now', 'tips' => [], 'checklist' => [],
            'link_trusted' => null, 'signals' => [], 'links' => [],
        ])]);

        $response('PHISHING', 0.97);
        $html = $this->actingAs($user)->post('/analyze', ['email_text' => 'Verify your account now', 'check_urls' => '0'])
            ->assertOk()
            ->assertSee('Warn your family and friends')
            ->assertSee('https://wa.me/?text=', false)
            ->assertSee('data-share-en=', false)
            ->getContent();
        $this->assertLessThan(strpos($html, 'Detected techniques'), strpos($html, 'id="share"'));

        // A fresh fake: stubs added on top of the first would never be reached.
        Http::swap(new \Illuminate\Http\Client\Factory);
        $response('LEGITIMATE', 0.03);
        $html = $this->actingAs($user)->post('/analyze', ['email_text' => 'Lunch on Friday?', 'check_urls' => '0'])
            ->assertOk()
            ->assertSee('Share this result')
            ->getContent();
        $this->assertGreaterThan(strpos($html, 'Model details'), strpos($html, 'id="share"'));
    }
}
