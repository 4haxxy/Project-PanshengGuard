<?php

namespace Tests\Feature;

use App\Models\Scan;
use App\Models\User;
use App\Services\ThreatIntel;
use App\Support\BrandDetector;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\Http;
use Tests\TestCase;

class ThreatIntelTest extends TestCase
{
    use RefreshDatabase;

    private const SUSPENDED = 'urgent account suspend dear value customer detect unauthorized login activity verify identity immediately avoid permanent closure';

    protected function setUp(): void
    {
        parent::setUp();

        Http::fake(['*/api/health' => Http::response(['status' => 'ok', 'model_loaded' => true])]);
    }

    private function scan(array $attributes): Scan
    {
        return Scan::create($attributes + [
            'email_snippet' => 'An email',
            'label' => 'PHISHING',
            'probability' => 0.95,
            'sophistication_score' => 50,
            'risk' => 'High Risk',
            'techniques' => [],
            'clean_tokens' => '',
        ]);
    }

    private function admin(): User
    {
        $admin = User::factory()->create();
        $admin->forceFill(['is_admin' => true])->save();

        return $admin;
    }

    /** Three reports of one Maybank email, one unrelated phishing email, two repeats of an ordinary one. */
    private function seedCampaign(): array
    {
        [$alice, $bob] = User::factory()->count(2)->create();
        $snippet = "Fwd: URGENT: Your Maybank2u account has been suspended\nDear Valued Customer, verify at https://maybank2u-secure.example/login";

        $reports = [
            $this->scan(['user_id' => $alice->id, 'email_snippet' => $snippet, 'clean_tokens' => self::SUSPENDED, 'evidence_source' => 'web']),
            $this->scan(['user_id' => $bob->id, 'email_snippet' => $snippet, 'clean_tokens' => self::SUSPENDED . ' today', 'evidence_source' => 'extension']),
            $this->scan(['session_id' => 'guest-session', 'email_snippet' => $snippet, 'clean_tokens' => 'please ' . self::SUSPENDED]),
        ];

        $this->scan(['email_snippet' => 'Claim your prize', 'clean_tokens' => 'congratulation winner lucky draw prize claim voucher shopping reward redeem']);

        foreach (range(1, 2) as $_) {
            $this->scan(['label' => 'LEGITIMATE', 'probability' => 0.05, 'email_snippet' => 'Class schedule',
                'clean_tokens' => 'class schedule week lab session wednesday move room let know question lecturer']);
        }

        return $reports;
    }

    public function test_brand_detector_finds_brands_and_lookalike_domains(): void
    {
        $detector = new BrandDetector(config('brands'));

        $found = $detector->detect('your maybank2u account is locked', ['maybank2u-secure.example', 'www.maybank2u.com.my']);
        $this->assertSame(['Maybank'], array_keys($found));
        $this->assertSame(['maybank2u-secure.example'], $found['Maybank']['lookalikes']);

        $this->assertArrayHasKey("Touch 'n Go eWallet", $detector->detect("reload your touch 'n go ewallet"));
        $this->assertArrayHasKey('JPJ', $detector->detect('bayar saman jpj anda sekarang'));
        $this->assertArrayHasKey('PayPal', $detector->detect('nothing here', ['secure-paypal.example']));

        // Misspelt brand domains (typosquatting) are lookalikes too.
        $this->assertSame(['maybannk2u-secure.com'], $detector->detect('', ['maybannk2u-secure.com'])['Maybank']['lookalikes']);
        $this->assertArrayHasKey('PayPal', $detector->detect('', ['paypa1-billing.example']));

        // Ordinary words, and hosts that merely contain or resemble a brand name, are left alone.
        $this->assertSame([], $detector->detect(
            'a digital outlook: grab a coffee, pos the letter, boost morale',
            ['pineapple.example', 'digital-news.example', 'cloudflare.com', 'ample.example', 'shopping.example'],
        ));
    }

    public function test_repeated_phishing_reports_form_one_campaign(): void
    {
        $reports = $this->seedCampaign();

        $campaigns = app(ThreatIntel::class)->analyse()['campaigns'];

        $this->assertCount(1, $campaigns);
        $campaign = $campaigns[0];
        $this->assertSame(sprintf('CMP-%04d', $reports[0]->id), $campaign['key']);
        $this->assertSame('URGENT: Your Maybank2u account has been suspended', $campaign['title']);
        $this->assertSame(3, $campaign['reports']);
        $this->assertSame(3, $campaign['reporters']);
        $this->assertSame([2, 1], [$campaign['users'], $campaign['guests']]);
        $this->assertFalse($campaign['mixed']);
        $this->assertTrue($campaign['active']);
        $this->assertSame(['Maybank'], $campaign['brands']);
        $this->assertSame(['maybank2u-secure.example'], $campaign['lookalikes']);
        $this->assertSame(['web' => 1, 'extension' => 1, 'eml' => 0, 'legacy' => 1], $campaign['channels']);
        $this->assertEqualsCanonicalizing(array_map(fn ($s) => $s->id, $reports), $campaign['scans']->keys()->all());
    }

    public function test_a_campaign_with_disagreeing_verdicts_is_flagged(): void
    {
        foreach (['PHISHING', 'PHISHING', 'LEGITIMATE'] as $label) {
            $this->scan(['label' => $label, 'clean_tokens' => self::SUSPENDED]);
        }

        $campaign = app(ThreatIntel::class)->analyse()['campaigns'][0];

        $this->assertTrue($campaign['mixed']);
        $this->assertSame([2, 1], [$campaign['phishing'], $campaign['legitimate']]);
    }

    public function test_short_or_ordinary_repeats_are_not_campaigns(): void
    {
        foreach (range(1, 3) as $_) {
            $this->scan(['clean_tokens' => 'link']);
        }
        foreach (range(1, 3) as $_) {
            $this->scan(['label' => 'LEGITIMATE', 'clean_tokens' => 'onexox black itemise bill account summary mobile bill date total']);
        }

        $this->assertSame([], app(ThreatIntel::class)->analyse()['campaigns']);
    }

    public function test_brand_statistics_count_phishing_and_lookalikes(): void
    {
        $this->seedCampaign();
        $this->scan(['label' => 'LEGITIMATE', 'probability' => 0.05, 'email_snippet' => 'Your Maybank statement is ready']);

        $result = app(ThreatIntel::class)->analyse();
        $maybank = collect($result['brands'])->firstWhere('name', 'Maybank');

        $this->assertSame(3, $maybank['phishing']);
        $this->assertSame(4, $maybank['mentions']);
        $this->assertSame(3, array_sum($maybank['trend']));
        $this->assertSame(['Bank' => 3], $result['categories']);
        $this->assertSame(['maybank2u-secure.example'], $result['lookalikes']);
    }

    public function test_admin_pages_show_campaigns_and_brands(): void
    {
        $reports = $this->seedCampaign();
        $admin = $this->admin();

        $this->actingAs($admin)->get('/admin/threats')
            ->assertOk()
            ->assertSee('URGENT: Your Maybank2u account has been suspended')
            ->assertSee('maybank2u-secure.example')
            ->assertSee('Maybank');

        $this->actingAs($admin)->get('/admin')
            ->assertOk()
            ->assertSee('Top campaigns')
            ->assertSee('URGENT: Your Maybank2u account has been suspended');

        $this->actingAs($admin)->get(route('admin.scans.show', $reports[1]))
            ->assertOk()
            ->assertSee(sprintf('CMP-%04d', $reports[0]->id));

        $this->actingAs(User::factory()->create())->get('/admin/threats')->assertNotFound();
    }
}
