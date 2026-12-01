<?php

namespace Tests\Feature;

use App\Models\CustodyEvent;
use App\Models\Scan;
use App\Models\User;
use App\Services\EvidenceLedger;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Http\Client\Request as HttpRequest;
use Illuminate\Http\UploadedFile;
use Illuminate\Support\Facades\Http;
use Tests\TestCase;

/**
 * The Gmail extension's full check: the original message, as Gmail stores
 * it, analysed like an .eml upload on the website.
 */
class ExtensionFullCheckTest extends TestCase
{
    use RefreshDatabase;

    private const RAW = "From: Maybank <alert@maybank-secure.top>\r\nSubject: Statement\r\n\r\nYour statement is attached.\r\n";

    private const EML_RESULT = [
        'label' => 'LEGITIMATE',
        'is_phishing' => false,
        'probability' => 0.08,
        'sophistication_score' => 6.0,
        'risk' => 'Low Risk',
        'techniques' => [],
        'url_results' => [],
        'clean_tokens' => 'statement attach',
        'tips' => [],
        'checklist' => [],
        'link_trusted' => false,
        'signals' => [],
        'links' => [['host' => 'maybank2u-payment.com', 'trusted' => false]],
        'analysed_text' => "Statement\n\nYour statement is attached.",
        'eml' => [
            'subject' => 'Statement',
            'from_name' => 'Maybank',
            'from_address' => 'alert@maybank-secure.top',
            'from_domain' => 'maybank-secure.top',
            'auth' => ['spf' => 'fail', 'dkim' => 'pass', 'dmarc' => null, 'source' => 'Authentication-Results'],
            'received_hops' => 2,
            'origin_ip' => '203.0.113.9',
            'attachments' => [
                [
                    'filename' => 'logo.png', 'content_type' => 'image/png', 'size' => 900,
                    'sha256' => null, 'inline' => true, 'is_image' => true, 'flags' => [],
                ],
                [
                    'filename' => 'Invoice.pdf.exe', 'content_type' => 'application/octet-stream', 'size' => 22,
                    'sha256' => null, 'inline' => false, 'is_image' => false,
                    'flags' => [['code' => 'double_extension', 'text' => 'Double extension: it looks like a .pdf file but is really .exe.', 'severity' => 'high']],
                ],
                [
                    'filename' => 'Statement.pdf', 'content_type' => 'application/pdf', 'size' => 1400,
                    'sha256' => null, 'inline' => false, 'is_image' => false, 'flags' => [],
                    'pdf_links' => ['maybank2u-payment.com'],
                ],
            ],
            'images' => 1,
            'qr_codes' => [],
            'findings' => [
                ['code' => 'spf_fail', 'text' => 'SPF check failed (fail).', 'severity' => 'high'],
                ['code' => 'pdf_links', 'text' => 'A PDF attachment contains links.', 'severity' => 'info'],
                ['code' => 'reply_to', 'text' => 'Replies go to a different domain.', 'severity' => 'medium'],
            ],
        ],
    ];

    private function tokenFor(User $user): string
    {
        return $user->generateApiToken();
    }

    private function sendFile(string $token, ?UploadedFile $file = null)
    {
        return $this->withToken($token)->post('/api/extension/analyze-eml', [
            'eml_file' => $file ?? UploadedFile::fake()->createWithContent('message.eml', self::RAW),
        ], ['Accept' => 'application/json']);
    }

    public function test_the_whole_file_is_analysed_and_the_banner_gets_its_findings(): void
    {
        Http::fake(['*/api/analyze-eml' => Http::response(self::EML_RESULT)]);
        $user = User::factory()->create();

        $response = $this->sendFile($this->tokenFor($user))->assertOk();

        // Sent on as the website sends an upload, but never to VirusTotal.
        Http::assertSent(fn (HttpRequest $request) => str_ends_with($request->url(), '/api/analyze-eml')
            && $request['eml_base64'] === base64_encode(self::RAW)
            && $request['check_urls'] === false);

        $response->assertJson([
            'ok' => true,
            'label' => 'LEGITIMATE',
            'full_check' => true,
            'email_file' => [
                'auth' => ['spf' => 'fail', 'dkim' => 'pass', 'dmarc' => null],
                'from_domain' => 'maybank-secure.top',
                'pictures' => 1,
                'qr_codes' => 0,
            ],
        ]);

        // The inline logo is left out; the real attachments keep their warnings.
        $this->assertSame([
            ['name' => 'Invoice.pdf.exe', 'warnings' => ['Double extension: it looks like a .pdf file but is really .exe.'], 'virustotal' => null],
            ['name' => 'Statement.pdf', 'warnings' => [], 'virustotal' => null],
        ], $response->json('email_file.attachments'));

        // The same serious signs as the website report: file and links.
        $warnings = $response->json('warnings');
        $this->assertContains('SPF check failed (fail).', $warnings);
        $this->assertContains('Invoice.pdf.exe: Double extension: it looks like a .pdf file but is really .exe.', $warnings);
        $this->assertContains('A link (inside Statement.pdf) goes to maybank2u-payment.com, which imitates Maybank.', $warnings);
        // Findings worth reading, without the informational ones.
        $this->assertSame(['SPF check failed (fail).', 'Replies go to a different domain.'], array_column($response->json('email_file.findings'), 'text'));

        $scan = Scan::latest('id')->firstOrFail();
        $this->assertSame($user->id, $scan->user_id);
        $this->assertSame('extension', $scan->evidence_source);
        $this->assertSame(hash('sha256', self::RAW), $scan->evidence_sha256);
        $this->assertTrue($scan->evidenceIsFile());
        $this->assertArrayNotHasKey('from_address', $scan->eml_report);
        $this->assertTrue(app(EvidenceLedger::class)->verify($scan)['intact']);

        $acquired = $scan->custodyEvents->firstWhere('action', CustodyEvent::ACQUIRED);
        $this->assertStringStartsWith('Received via extension as the original email file (.eml)', $acquired->summary());
    }

    public function test_virustotal_checks_links_and_attachments_when_asked(): void
    {
        $result = self::EML_RESULT;
        $result['url_results'] = [
            ['url' => 'https://maybank2u-payment.com/login', 'status' => 'malicious', 'malicious' => 7, 'suspicious' => 1, 'total' => 90],
            ['url' => 'https://example.com/', 'status' => 'error', 'malicious' => 0, 'suspicious' => 0, 'total' => 0],
        ];
        $result['eml']['attachments'][1]['virustotal'] = ['status' => 'unknown', 'malicious' => 0, 'suspicious' => 0, 'total' => 0];
        $result['eml']['attachments'][2]['virustotal'] = ['status' => 'clean', 'malicious' => 0, 'suspicious' => 0, 'total' => 70];
        Http::fake(['*/api/analyze-eml' => Http::response($result)]);

        $response = $this->withToken($this->tokenFor(User::factory()->create()))->post('/api/extension/analyze-eml', [
            'eml_file' => UploadedFile::fake()->createWithContent('message.eml', self::RAW),
            'check_urls' => '1',
        ], ['Accept' => 'application/json'])->assertOk();

        Http::assertSent(fn (HttpRequest $request) => $request['check_urls'] === true);

        $response->assertJson([
            'virustotal' => ['links' => 2, 'files' => 2, 'flagged' => 1, 'unchecked' => 1],
            'email_file' => ['attachments' => [
                ['name' => 'Invoice.pdf.exe', 'virustotal' => 'unknown'],
                ['name' => 'Statement.pdf', 'virustotal' => 'clean'],
            ]],
        ]);
        // A link VirusTotal flags is a serious warning, as on the website.
        $this->assertContains('A link (inside Statement.pdf) goes to maybank2u-payment.com, which imitates Maybank.', $response->json('warnings'));
    }

    public function test_without_virustotal_there_is_no_summary(): void
    {
        Http::fake(['*/api/analyze-eml' => Http::response(self::EML_RESULT)]);

        $this->sendFile($this->tokenFor(User::factory()->create()))
            ->assertOk()
            ->assertJsonPath('virustotal', null)
            ->assertJsonPath('email_file.attachments.0.virustotal', null);
    }

    public function test_the_report_and_verification_page_treat_it_as_a_file(): void
    {
        Http::fake(['*/api/analyze-eml' => Http::response(self::EML_RESULT)]);
        $user = User::factory()->create();
        $this->sendFile($this->tokenFor($user))->assertOk();
        $scan = Scan::latest('id')->firstOrFail();

        $this->actingAs($user)->get(route('history.show', $scan))
            ->assertOk()
            ->assertSee('Sender, attachments and pictures')
            ->assertSee('Invoice.pdf.exe')
            ->assertSee('The words look harmless, but PanshengGuard found');

        $this->get(route('evidence.verify', $scan->verify_token))
            ->assertOk()
            ->assertSee('Original email file (.eml) taken from Gmail by the PanshengGuard extension')
            ->assertSee('id="evidenceFile"', false)
            ->assertSee('Download message');
    }

    public function test_a_text_scan_from_the_extension_reports_lookalike_links_too(): void
    {
        Http::fake(['*/api/analyze' => Http::response([
            'label' => 'LEGITIMATE', 'is_phishing' => false, 'probability' => 0.1, 'sophistication_score' => 4.0,
            'risk' => 'Low Risk', 'techniques' => [], 'url_results' => [], 'clean_tokens' => 'statement ready',
            'tips' => [], 'checklist' => [], 'link_trusted' => false, 'signals' => [],
            'links' => [['host' => 'maybannk2u-secure.com', 'trusted' => false]],
        ])]);

        $this->withToken($this->tokenFor(User::factory()->create()))
            ->postJson('/api/extension/analyze', ['email_text' => "Statement ready\nhttps://maybannk2u-secure.com"])
            ->assertOk()
            ->assertJson([
                'full_check' => false,
                'email_file' => null,
                'warnings' => ['A link goes to maybannk2u-secure.com, which imitates Maybank.'],
            ]);

        $scan = Scan::latest('id')->firstOrFail();
        $this->assertFalse($scan->evidenceIsFile());
        $this->assertSame('PanshengGuard Gmail extension', $scan->acquisitionMethod());
    }

    public function test_a_file_over_10_mb_is_refused_so_the_extension_can_fall_back(): void
    {
        Http::fake();

        $this->sendFile($this->tokenFor(User::factory()->create()), UploadedFile::fake()->create('message.eml', 10241))
            ->assertStatus(422)
            ->assertJsonPath('message', 'This email is larger than 10 MB, too large for a full check.');

        Http::assertNothingSent();
        $this->assertSame(0, Scan::count());
    }

    public function test_it_needs_a_valid_token(): void
    {
        Http::fake();

        $this->post('/api/extension/analyze-eml', [
            'eml_file' => UploadedFile::fake()->createWithContent('message.eml', self::RAW),
        ], ['Accept' => 'application/json'])->assertUnauthorized();

        Http::assertNothingSent();
    }
}
