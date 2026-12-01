<?php

namespace Tests\Feature;

use App\Models\Scan;
use App\Models\User;
use App\Services\EvidenceLedger;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Http\Client\Request as HttpRequest;
use Illuminate\Http\UploadedFile;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Http;
use Tests\TestCase;

/**
 * Uploading the original email as an .eml file: attachments, pictures and
 * sender checks on top of the text analysis.
 */
class EmlUploadTest extends TestCase
{
    use RefreshDatabase;

    private const RAW = "From: Pos Laju <notify@poslaju-delivery.top>\r\nSubject: Parcel on hold\r\n\r\nSee image.\r\n";

    protected function setUp(): void
    {
        parent::setUp();

        Http::fake(['*/api/analyze-eml' => Http::response([
            'label' => 'LEGITIMATE',
            'is_phishing' => false,
            'probability' => 0.04,
            'sophistication_score' => 5.0,
            'risk' => 'Low Risk',
            'techniques' => [],
            'url_results' => [],
            'clean_tokens' => 'parcel hold see image',
            'tips' => [],
            'checklist' => [],
            'link_trusted' => false,
            'trust_score' => 0.3,
            'signals' => [],
            'links' => [['host' => 'poslaju-redelivery.xyz', 'trusted' => false], ['host' => 'maybank2u-payment.com', 'trusted' => false]],
            'analysed_text' => "Parcel on hold\n\nSee image.",
            'eml' => [
                'subject' => 'Parcel on hold',
                'from_name' => 'Pos Laju',
                'from_address' => 'notify@poslaju-delivery.top',
                'from_domain' => 'poslaju-delivery.top',
                'reply_to_domain' => null,
                'return_path_domain' => null,
                'date' => null,
                'auth' => ['spf' => 'fail', 'dkim' => null, 'dmarc' => 'fail', 'source' => 'Authentication-Results'],
                'received_hops' => 2,
                'origin_ip' => '203.0.113.9',
                'attachments' => [
                    [
                        'filename' => 'pay.png', 'content_type' => 'image/png', 'size' => 8536,
                        'sha256' => str_repeat('a', 64), 'inline' => true, 'is_image' => true,
                        'flags' => [], 'virustotal' => null,
                    ],
                    [
                        'filename' => 'Invoice.pdf.exe', 'content_type' => 'application/octet-stream', 'size' => 22,
                        'sha256' => str_repeat('b', 64), 'inline' => false, 'is_image' => false,
                        'flags' => [['code' => 'double_extension', 'text' => 'Double extension: it looks like a .pdf file but is really .exe.', 'severity' => 'high']],
                        'virustotal' => ['status' => 'unknown', 'malicious' => 0, 'suspicious' => 0, 'total' => 0],
                    ],
                    [
                        'filename' => 'Statement.pdf', 'content_type' => 'application/pdf', 'size' => 1400,
                        'sha256' => str_repeat('c', 64), 'inline' => false, 'is_image' => false,
                        'flags' => [['code' => 'pdf_javascript', 'text' => 'The PDF contains JavaScript, which can run as soon as it is opened.', 'severity' => 'high']],
                        'virustotal' => ['status' => 'unknown', 'malicious' => 0, 'suspicious' => 0, 'total' => 0],
                        'pdf_links' => ['maybank2u-payment.com', 'not a host!'],
                    ],
                ],
                'images' => 1,
                'remote_images' => 0,
                'body_words' => 2,
                'qr_codes' => [['source' => 'pay.png', 'kind' => 'link', 'host' => 'poslaju-redelivery.xyz']],
                'findings' => [
                    ['code' => 'spf_fail', 'text' => 'SPF check failed (fail): the sending server is not allowed to send for this domain.', 'severity' => 'high'],
                    ['code' => 'image_heavy', 'text' => 'Most of this email is pictures, with almost no text.', 'severity' => 'high'],
                ],
            ],
        ])]);
    }

    private function upload(User $user, array $extra = [])
    {
        return $this->actingAs($user)->post('/analyze', $extra + [
            'eml_file' => UploadedFile::fake()->createWithContent('parcel.eml', self::RAW),
            'check_urls' => '1',
        ]);
    }

    public function test_an_uploaded_file_is_analysed_hashed_and_sealed(): void
    {
        $this->upload(User::factory()->create())->assertOk();

        Http::assertSent(fn (HttpRequest $request) => str_ends_with($request->url(), '/api/analyze-eml')
            && $request['eml_base64'] === base64_encode(self::RAW)
            && $request['check_urls'] === true);

        $scan = Scan::latest('id')->firstOrFail();
        $this->assertSame('eml', $scan->evidence_source);
        // The evidence hash covers the file byte for byte, with no normalising.
        $this->assertSame(hash('sha256', self::RAW), $scan->evidence_sha256);
        $this->assertSame(strlen(self::RAW), $scan->evidence_bytes);
        $this->assertStringStartsWith('Parcel on hold', $scan->email_snippet);

        $report = $scan->eml_report;
        $this->assertArrayNotHasKey('from_address', $report);
        $this->assertSame('poslaju-delivery.top', $report['from_domain']);
        $this->assertSame('Invoice.pdf.exe', $report['attachments'][1]['filename']);
        $this->assertSame(str_repeat('b', 64), $report['attachments'][1]['sha256']);
        // Hosts only, and anything that is not a host name is dropped.
        $this->assertSame(['maybank2u-payment.com'], $report['attachments'][2]['pdf_links']);

        $this->assertTrue(app(EvidenceLedger::class)->verify($scan)['intact']);
        DB::table('scans')->where('id', $scan->id)->update(['eml_report' => json_encode(['attachments' => []])]);
        $this->assertFalse(app(EvidenceLedger::class)->verify($scan->fresh())['seal_ok']);
    }

    public function test_the_report_shows_the_file_checks_and_overrides_a_harmless_text_score(): void
    {
        $this->upload(User::factory()->create())
            ->assertOk()
            ->assertSee('The words look harmless, but PanshengGuard found')
            // Links inside a PDF attachment: listed with the file, judged with the other links.
            ->assertSee('Links inside the PDF')
            ->assertSee('Inside Statement.pdf')
            ->assertSee('Imitates Maybank')
            ->assertSee('The PDF contains JavaScript')
            ->assertSee('Sender, attachments and pictures')
            ->assertSee('Invoice.pdf.exe')
            ->assertSee('Double extension')
            ->assertSee('Never seen by VirusTotal')
            ->assertSee('FAIL')
            ->assertSee('203.0.113.9')
            ->assertSee('leads to')
            ->assertSee('poslaju-redelivery.xyz')
            ->assertSee('From a QR code');
    }

    public function test_saved_report_verification_page_and_pdf_handle_a_file(): void
    {
        $user = User::factory()->create();
        $this->upload($user)->assertOk();
        $scan = Scan::latest('id')->firstOrFail();

        $this->actingAs($user)->get(route('history.show', $scan))
            ->assertOk()
            ->assertSee('Sender, attachments and pictures');

        $this->get(route('evidence.verify', $scan->verify_token))
            ->assertOk()
            ->assertSee('Original email file (.eml) uploaded to PanshengGuard')
            ->assertSee('id="evidenceFile"', false);

        $this->actingAs($user)->post(route('history.evidence', $scan))
            ->assertOk()
            ->assertHeader('content-type', 'application/pdf');

        $this->assertStringContainsString('as an uploaded .eml file', $scan->custodyEvents()->first()->summary());
    }

    public function test_only_eml_files_are_accepted(): void
    {
        $user = User::factory()->create();

        $this->actingAs($user)->post('/analyze', ['eml_file' => UploadedFile::fake()->createWithContent('invoice.pdf', '%PDF-1.4')])
            ->assertSessionHasErrors('eml_file');

        $this->actingAs($user)->post('/analyze', ['eml_file' => UploadedFile::fake()->create('huge.eml', 10241)])
            ->assertSessionHasErrors('eml_file');

        $this->actingAs($user)->post('/analyze', [])
            ->assertSessionHasErrors('email_text');

        Http::assertNothingSent();
    }

    public function test_an_unticked_link_check_box_turns_virustotal_off(): void
    {
        $this->upload(User::factory()->create(), ['check_urls' => '0'])->assertOk();

        Http::assertSent(fn (HttpRequest $request) => $request['check_urls'] === false);
    }

    public function test_the_scanner_offers_the_upload(): void
    {
        $this->get('/')
            ->assertOk()
            ->assertSee('enctype="multipart/form-data"', false)
            ->assertSee('name="eml_file"', false)
            ->assertSee('Or upload the original email (.eml)');
    }
}
