<?php

namespace Tests\Feature;

use App\Models\Scan;
use App\Models\User;
use App\Services\EvidenceLedger;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Http;
use Tests\TestCase;

/**
 * The "Threat intelligence" section of a user's own report: seen before on
 * PanshengGuard, brands the email uses, and every domain it links to.
 */
class ScanIntelTest extends TestCase
{
    use RefreshDatabase;

    private const TOKENS = 'urgent account suspend dear value customer detect unauthorized login activity verify identity immediately avoid permanent closure';

    private function fakeApi(array $overrides = []): void
    {
        Http::fake(['*/api/analyze' => Http::response($overrides + [
            'label' => 'PHISHING',
            'is_phishing' => true,
            'probability' => 0.97,
            'sophistication_score' => 60.0,
            'risk' => 'High Risk',
            'techniques' => ['urgency' => ['immediately']],
            'url_results' => [],
            'clean_tokens' => self::TOKENS,
            'tips' => [],
            'checklist' => [],
            'link_trusted' => false,
            'signals' => [],
            'links' => [
                ['host' => 'maybannk2u-secure.com', 'trusted' => false],
                ['host' => 'www.maybank2u.com.my', 'trusted' => true],
            ],
        ])]);
    }

    private function analyse(User $user, string $text = "URGENT: Your Maybank2u account has been suspended\nVerify now")
    {
        return $this->actingAs($user)->post('/analyze', ['email_text' => $text, 'check_urls' => '0']);
    }

    public function test_linked_domains_are_stored_and_sealed(): void
    {
        $this->fakeApi(['links' => [
            ['host' => 'MaybannK2u-Secure.com', 'trusted' => false],
            ['host' => 'maybannk2u-secure.com', 'trusted' => false],
            ['host' => 'bad host/with path', 'trusted' => true],
        ]]);

        $this->analyse(User::factory()->create())->assertOk();
        $scan = Scan::latest('id')->firstOrFail();

        $this->assertSame([['host' => 'maybannk2u-secure.com', 'trusted' => false]], $scan->link_hosts);
        $this->assertTrue(app(EvidenceLedger::class)->verify($scan)['intact']);

        // The list is sealed with the other findings.
        DB::table('scans')->where('id', $scan->id)->update(['link_hosts' => json_encode([['host' => 'example.com', 'trusted' => true]])]);
        $this->assertFalse(app(EvidenceLedger::class)->verify($scan->fresh())['seal_ok']);
    }

    public function test_report_shows_lookalike_brand_and_each_domain(): void
    {
        $this->fakeApi();

        $this->analyse(User::factory()->create())
            ->assertOk()
            ->assertSee('Uses the name Maybank')
            ->assertSee('maybannk2u-secure.com')
            ->assertSee('maybank2u.com.my')
            ->assertSee('Lookalike')
            ->assertSee('Imitates Maybank')
            ->assertSee('On the trusted list')
            ->assertSee('link checking was off for this analysis')
            ->assertSee('No one else has reported an email like this yet.');
    }

    public function test_a_lookalike_link_raises_the_alarm_even_when_the_words_look_harmless(): void
    {
        $this->fakeApi(['label' => 'LEGITIMATE', 'is_phishing' => false, 'probability' => 0.12, 'techniques' => []]);

        $this->analyse(User::factory()->create(), "Your statement is ready\nView it online.")
            ->assertOk()
            ->assertSee('The words look harmless, but PanshengGuard found 1 serious warning sign')
            ->assertSee('maybannk2u-secure.com, which imitates Maybank')
            // The share panel turns into a warning too.
            ->assertSee('Warn your family and friends')
            ->assertSee('AMARAN: Email ini mencurigakan');
    }

    public function test_report_says_how_often_the_email_has_been_seen(): void
    {
        foreach (User::factory()->count(3)->create() as $other) {
            Scan::create([
                'user_id' => $other->id, 'email_snippet' => 'URGENT: Your Maybank2u account has been suspended',
                'label' => 'PHISHING', 'probability' => 0.95, 'sophistication_score' => 50,
                'risk' => 'High Risk', 'techniques' => [], 'clean_tokens' => self::TOKENS,
            ]);
        }

        $this->fakeApi();

        $this->analyse(User::factory()->create())
            ->assertOk()
            ->assertSee('Reported 4 times')
            ->assertSee('by 4 different people')
            ->assertSee('4 of those reports were classified phishing.')
            ->assertSee('Active campaign');
    }

    public function test_an_email_without_links_says_so(): void
    {
        $this->fakeApi(['link_trusted' => null, 'links' => [], 'clean_tokens' => 'hello team lunch friday']);

        $this->analyse(User::factory()->create(), 'Hello team, lunch on Friday?')
            ->assertOk()
            ->assertSee('This email contains no links.')
            ->assertDontSee('No URLs were found, or link scanning was turned off');
    }

    public function test_extension_scans_explain_why_links_were_not_checked(): void
    {
        $user = User::factory()->create();
        $scan = Scan::create([
            'user_id' => $user->id, 'email_snippet' => 'Your parcel is on hold',
            'label' => 'PHISHING', 'probability' => 0.9, 'sophistication_score' => 40,
            'risk' => 'High Risk', 'techniques' => [], 'clean_tokens' => 'parcel hold pay fee',
            'link_trusted' => false, 'evidence_source' => 'extension',
            'link_hosts' => [['host' => 'poslaju-redelivery.xyz', 'trusted' => false]],
        ]);

        $this->actingAs($user)->get(route('history.show', $scan))
            ->assertOk()
            ->assertSee('poslaju-redelivery.xyz')
            ->assertSee('Imitates Pos Malaysia')
            ->assertSee('VirusTotal was turned off in the Gmail extension');
    }

    public function test_older_scans_fall_back_to_the_links_they_have(): void
    {
        $user = User::factory()->create();
        $scan = Scan::create([
            'user_id' => $user->id, 'email_snippet' => 'Log in at https://secure-paypal.example/login now',
            'label' => 'PHISHING', 'probability' => 0.9, 'sophistication_score' => 40,
            'risk' => 'High Risk', 'techniques' => [], 'clean_tokens' => 'log now', 'link_trusted' => false,
        ]);

        $this->actingAs($user)->get(route('history.show', $scan))
            ->assertOk()
            ->assertSee('Imitates PayPal')
            // The domain list shows the host alone, not the path.
            ->assertSee('<span class="intel-url" title="secure-paypal.example">secure-paypal.example</span>', false);
    }
}
