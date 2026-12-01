<?php

namespace Tests\Feature;

use App\Models\CustodyEvent;
use App\Models\Scan;
use App\Models\User;
use App\Services\EvidenceLedger;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Http;
use LogicException;
use Tests\TestCase;

class EvidenceReportTest extends TestCase
{
    use RefreshDatabase;

    private const EMAIL = "Dear customer,\r\nYour Maybank2u account is suspended. Verify now at https://maybank2u-secure.example/login\r\n  ";

    protected function setUp(): void
    {
        parent::setUp();

        Http::fake([
            '*/api/analyze' => Http::response([
                'label' => 'PHISHING',
                'is_phishing' => true,
                'probability' => 0.973,
                'sophistication_score' => 62.0,
                'risk' => 'High Risk',
                'techniques' => ['urgency' => ['now'], 'fear' => ['suspended']],
                'url_results' => [[
                    'url' => 'https://maybank2u-secure.example/login',
                    'status' => 'malicious', 'malicious' => 7, 'suspicious' => 1, 'total' => 93,
                ]],
                'clean_tokens' => 'dear customer account suspend verify',
                'tips' => [],
                'checklist' => [],
                'link_trusted' => false,
                'signals' => ['Link imitates a known brand'],
            ]),
        ]);
    }

    private function analyseAs(User $user): Scan
    {
        $this->actingAs($user)->post('/analyze', ['email_text' => self::EMAIL])->assertOk();

        return Scan::latest('id')->firstOrFail();
    }

    public function test_analysis_records_evidence_hash_seal_and_custody_log(): void
    {
        $scan = $this->analyseAs(User::factory()->create());

        // The hash covers the text after line endings are normalised and the
        // ends trimmed - what verify.js reproduces in the browser.
        $canonical = "Dear customer,\nYour Maybank2u account is suspended. Verify now at https://maybank2u-secure.example/login";
        $this->assertSame(hash('sha256', $canonical), $scan->evidence_sha256);
        $this->assertSame(strlen($canonical), $scan->evidence_bytes);
        $this->assertSame('web', $scan->evidence_source);
        $this->assertMatchesRegularExpression('/^[A-Za-z0-9]{32}$/', $scan->verify_token);

        $this->assertSame(
            [CustodyEvent::ACQUIRED, CustodyEvent::ANALYSED, CustodyEvent::SEALED],
            $scan->custodyEvents->pluck('action')->all(),
        );

        $result = app(EvidenceLedger::class)->verify($scan->fresh());
        $this->assertTrue($result['intact']);
    }

    public function test_editing_stored_findings_breaks_the_seal(): void
    {
        $scan = $this->analyseAs(User::factory()->create());

        DB::table('scans')->where('id', $scan->id)->update(['label' => 'LEGITIMATE']);

        $result = app(EvidenceLedger::class)->verify($scan->fresh());
        $this->assertFalse($result['seal_ok']);
        $this->assertFalse($result['intact']);
    }

    public function test_editing_a_custody_entry_breaks_the_chain_from_that_entry(): void
    {
        $scan = $this->analyseAs(User::factory()->create());

        DB::table('custody_events')
            ->where('scan_id', $scan->id)->where('sequence', 2)
            ->update(['actor_label' => 'Someone else']);

        $result = app(EvidenceLedger::class)->verify($scan->fresh());
        $this->assertTrue($result['seal_ok']);
        $this->assertFalse($result['chain_ok']);
        $this->assertSame(2, $result['broken_at']);
    }

    public function test_removing_a_custody_entry_breaks_the_chain(): void
    {
        $scan = $this->analyseAs(User::factory()->create());

        DB::table('custody_events')->where('scan_id', $scan->id)->where('sequence', 2)->delete();

        $result = app(EvidenceLedger::class)->verify($scan->fresh());
        $this->assertFalse($result['chain_ok']);
    }

    public function test_custody_entries_cannot_be_changed_through_the_model(): void
    {
        $scan = $this->analyseAs(User::factory()->create());
        $event = $scan->custodyEvents->first();

        $this->expectException(LogicException::class);
        $event->update(['actor_label' => 'Rewritten']);
    }

    public function test_owner_can_download_the_evidence_report_and_the_export_is_logged(): void
    {
        $user = User::factory()->create();
        $scan = $this->analyseAs($user);

        $response = $this->actingAs($user)->post(route('history.evidence', $scan));

        $response->assertOk();
        $this->assertSame('application/pdf', $response->headers->get('content-type'));
        $this->assertStringStartsWith('%PDF', $response->getContent());
        $this->assertStringContainsString($scan->caseNumber(), (string) $response->headers->get('content-disposition'));

        $last = $scan->custodyEvents()->get()->last();
        $this->assertSame(CustodyEvent::EXPORTED, $last->action);
        $this->assertSame(4, $last->sequence);
        $this->assertSame($user->id, $last->user_id);
        $this->assertTrue(app(EvidenceLedger::class)->verify($scan->fresh())['intact']);
    }

    public function test_other_users_and_guests_cannot_download_the_report(): void
    {
        $scan = $this->analyseAs(User::factory()->create());

        $this->actingAs(User::factory()->create())
            ->post(route('history.evidence', $scan))
            ->assertForbidden();

        $this->assertSame(3, $scan->custodyEvents()->count());
    }

    public function test_history_page_shows_the_custody_section(): void
    {
        $user = User::factory()->create();
        $scan = $this->analyseAs($user);

        $this->actingAs($user)->get(route('history.show', $scan))
            ->assertOk()
            ->assertSee('Evidence &amp; chain of custody', false)
            ->assertSee('Integrity verified')
            ->assertSee($scan->evidence_sha256);
    }

    public function test_verification_page_confirms_a_printed_report_and_logs_it_once(): void
    {
        $user = User::factory()->create();
        $scan = $this->analyseAs($user);
        $this->actingAs($user)->post(route('history.evidence', $scan))->assertOk();
        $export = $scan->custodyEvents()->where('action', CustodyEvent::EXPORTED)->firstOrFail();

        auth()->logout();
        $url = route('evidence.verify', $scan->verify_token) . '?r=' . $export->sequence . '&h=' . substr($export->hash, 0, 16);

        $this->get($url)
            ->assertOk()
            ->assertSee('Verified: this printed report matches the sealed record')
            ->assertDontSee($user->email);

        $this->get($url)->assertOk();

        $verified = $scan->custodyEvents()->where('action', CustodyEvent::VERIFIED)->get();
        $this->assertCount(1, $verified);
        $this->assertSame('match', $verified->first()->details['result']);
        $this->assertTrue(app(EvidenceLedger::class)->verify($scan->fresh())['intact']);
    }

    public function test_verification_page_rejects_a_report_whose_hash_does_not_match(): void
    {
        $user = User::factory()->create();
        $scan = $this->analyseAs($user);
        $this->actingAs($user)->post(route('history.evidence', $scan))->assertOk();

        $this->get(route('evidence.verify', $scan->verify_token) . '?r=4&h=0000000000000000')
            ->assertOk()
            ->assertSee('Not verified: this printed report does not match the record');
    }

    public function test_verification_page_without_report_details_only_shows_the_record(): void
    {
        $scan = $this->analyseAs(User::factory()->create());

        $this->get(route('evidence.verify', $scan->verify_token))
            ->assertOk()
            ->assertSee('Record intact');

        $this->assertSame(3, $scan->custodyEvents()->count());
    }

    public function test_unknown_verification_token_is_not_found(): void
    {
        $this->get('/verify/' . str_repeat('a', 32))->assertNotFound();
    }

    public function test_scans_made_before_evidence_capture_are_sealed_retrospectively(): void
    {
        $user = User::factory()->create();
        $legacy = Scan::create([
            'user_id' => $user->id,
            'email_snippet' => 'Old scan from before the evidence feature',
            'label' => 'PHISHING',
            'probability' => 0.81,
            'sophistication_score' => 40,
            'risk' => 'High Risk',
            'techniques' => ['urgency' => ['today']],
            'url_results' => [],
        ]);

        $this->actingAs($user)->get(route('history.show', $legacy))->assertOk()->assertSee('Not sealed yet');

        $this->actingAs($user)->post(route('history.evidence', $legacy))->assertOk();

        $legacy->refresh();
        $this->assertNotNull($legacy->seal_sha256);
        $this->assertNull($legacy->evidence_sha256);

        $events = $legacy->custodyEvents()->get();
        $this->assertSame([CustodyEvent::SEALED, CustodyEvent::EXPORTED], $events->pluck('action')->all());
        $this->assertTrue($events->first()->details['retrospective']);
        $this->assertTrue(app(EvidenceLedger::class)->verify($legacy)['intact']);
    }

    public function test_deleting_a_scan_removes_its_custody_log(): void
    {
        $user = User::factory()->create();
        $scan = $this->analyseAs($user);

        $this->actingAs($user)->delete(route('history.destroy', $scan))->assertRedirect();

        $this->assertSame(0, CustodyEvent::where('scan_id', $scan->id)->count());
    }
}
