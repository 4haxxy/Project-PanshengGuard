<?php

namespace Tests\Feature;

use App\Models\AdminAuditLog;
use App\Models\CustodyEvent;
use App\Models\Scan;
use App\Models\User;
use App\Services\AdminAudit;
use App\Services\EvidenceLedger;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Http\Client\Factory as HttpFactory;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Http;
use LogicException;
use Tests\TestCase;

class AdminPanelTest extends TestCase
{
    use RefreshDatabase;

    protected function setUp(): void
    {
        parent::setUp();

        Http::fake([
            '*/api/health' => Http::response([
                'status' => 'ok', 'model_loaded' => true, 'model' => 'LogisticRegression',
                'features' => 5014, 'threshold' => 0.5, 'dataset' => 'malaysia.csv',
                'trained_at' => '2026-11-01T10:00:00+00:00', 'virustotal_configured' => true,
            ]),
            '*/api/analyze' => Http::response([
                'label' => 'PHISHING',
                'is_phishing' => true,
                'probability' => 0.91,
                'sophistication_score' => 55.0,
                'risk' => 'High Risk',
                'techniques' => ['urgency' => ['now']],
                'url_results' => [[
                    'url' => 'https://bank-login.example/verify',
                    'status' => 'malicious', 'malicious' => 5, 'suspicious' => 0, 'total' => 90,
                ]],
                'clean_tokens' => 'account verify now',
                'tips' => [],
                'checklist' => [],
                'link_trusted' => false,
                'signals' => ['Asks for your password'],
            ]),
        ]);
    }

    private function admin(): User
    {
        $admin = User::factory()->create(['name' => 'Ada Admin']);
        $admin->forceFill(['is_admin' => true])->save();

        return $admin;
    }

    private function scanBy(User $user): Scan
    {
        $this->actingAs($user)->post('/analyze', ['email_text' => 'Verify your account now at https://bank-login.example/verify'])->assertOk();

        return Scan::latest('id')->firstOrFail();
    }

    public function test_admin_pages_are_hidden_from_everyone_else(): void
    {
        $this->get('/admin')->assertRedirect('/login');

        $user = User::factory()->create();
        foreach (['/admin', '/admin/cases', '/admin/users', '/admin/audit'] as $url) {
            $this->actingAs($user)->get($url)->assertNotFound();
        }
        $this->actingAs($user)->post('/admin/integrity')->assertNotFound();
        $this->actingAs($user)->get('/')->assertDontSee('href="' . route('admin.dashboard') . '"', false);
    }

    public function test_admin_sees_overview_with_stats_and_health(): void
    {
        $this->scanBy(User::factory()->create());
        $admin = $this->admin();

        $this->actingAs($admin)->get('/admin')
            ->assertOk()
            ->assertSee('Admin panel')
            ->assertSee('LogisticRegression');

        $this->actingAs($admin)->get('/admin/threats')
            ->assertOk()
            ->assertSee('bank-login.example')
            ->assertSee('Asks for your password');

        $this->actingAs($admin)->get('/')->assertSee('href="' . route('admin.dashboard') . '"', false);
    }

    public function test_overview_still_loads_when_the_api_is_down(): void
    {
        // A fresh factory: stubs added on top of setUp's would never be reached.
        Http::swap(new HttpFactory());
        Http::fake(['*/api/health' => Http::response(null, 500)]);

        $this->actingAs($this->admin())->get('/admin')
            ->assertOk()
            ->assertSee('Answered HTTP 500');
    }

    public function test_opening_a_case_is_logged_in_its_custody_chain_and_the_audit_log(): void
    {
        $owner = User::factory()->create();
        $scan = $this->scanBy($owner);
        $admin = $this->admin();

        $this->actingAs($admin)->get(route('admin.scans.show', $scan))
            ->assertOk()
            ->assertSee($scan->caseNumber())
            ->assertSee('Integrity verified');

        // Reloading in the same session does not add another entry.
        $this->actingAs($admin)->get(route('admin.scans.show', $scan))->assertOk();

        $events = $scan->fresh()->custodyEvents;
        $this->assertSame(CustodyEvent::ADMIN_VIEWED, $events->last()->action);
        $this->assertSame(1, $events->where('action', CustodyEvent::ADMIN_VIEWED)->count());
        $this->assertSame('Administrator: Ada Admin', $events->last()->actor_label);
        $this->assertTrue(app(EvidenceLedger::class)->verify($scan->fresh())['intact']);

        $entry = AdminAuditLog::sole();
        $this->assertSame(AdminAuditLog::CASE_VIEWED, $entry->action);
        $this->assertSame($scan->id, $entry->subject_id);

        // The owner sees the access in their own history.
        $this->actingAs($owner)->get(route('history.show', $scan))->assertSee('Viewed by administrator');
    }

    public function test_opening_a_legacy_case_seals_it_retrospectively(): void
    {
        $scan = Scan::create([
            'email_snippet' => 'Old scan', 'label' => 'LEGITIMATE', 'probability' => 0.1,
            'sophistication_score' => 5, 'risk' => 'Low Risk', 'techniques' => [],
        ]);

        $this->actingAs($this->admin())->get(route('admin.scans.show', $scan))->assertOk();

        $scan->refresh();
        $this->assertNotNull($scan->seal_sha256);
        $this->assertSame([CustodyEvent::SEALED, CustodyEvent::ADMIN_VIEWED], $scan->custodyEvents->pluck('action')->all());
        $this->assertTrue(AdminAuditLog::sole()->details['sealed_now']);
    }

    public function test_case_list_filters_and_flags_tampered_cases(): void
    {
        $user = User::factory()->create();
        $tampered = $this->scanBy($user);
        $clean = $this->scanBy($user);
        DB::table('scans')->where('id', $tampered->id)->update(['probability' => 0.01]);

        $this->actingAs($this->admin())->get('/admin/cases')
            ->assertOk()
            ->assertSee($tampered->caseNumber())
            ->assertSee($clean->caseNumber())
            ->assertSee('Tampered')
            ->assertSee('Intact');

        $this->get('/admin/cases?q=' . $clean->caseNumber())
            ->assertSee($clean->caseNumber())
            ->assertDontSee($tampered->caseNumber());

        $this->get('/admin/cases?owner=guest')->assertSee('No case matches these filters.');
    }

    public function test_integrity_sweep_reports_tampered_cases_and_is_audited(): void
    {
        $user = User::factory()->create();
        $tampered = $this->scanBy($user);
        $this->scanBy($user);
        DB::table('scans')->where('id', $tampered->id)->update(['label' => 'LEGITIMATE']);

        $admin = $this->admin();
        $this->actingAs($admin)->post('/admin/integrity')
            ->assertRedirect(route('admin.dashboard') . '#integrity')
            ->assertSessionHas('error');

        $entry = AdminAuditLog::sole();
        $this->assertSame(AdminAuditLog::INTEGRITY_SWEEP, $entry->action);
        $this->assertSame(2, $entry->details['checked']);
        $this->assertSame(1, $entry->details['intact']);
        $this->assertSame($tampered->caseNumber(), $entry->details['failed'][0]['case']);

        $this->actingAs($admin)->get('/admin')
            ->assertSee('1 of 2 sealed case(s) failed')
            ->assertSee('Findings changed after sealing');
    }

    public function test_disabling_an_account_signs_it_out_and_blocks_the_extension(): void
    {
        $user = User::factory()->create(['email' => 'user@example.com']);
        $token = $user->generateApiToken();
        $admin = $this->admin();

        $this->actingAs($admin)->post(route('admin.users.disable', $user), ['reason' => 'Abusing the scanner'])
            ->assertSessionHas('success');

        $this->assertTrue($user->fresh()->isDisabled());
        $this->assertSame('Abusing the scanner', AdminAuditLog::sole()->details['reason']);

        // An open session is ended on the next request.
        $this->actingAs($user->fresh())->get('/dashboard')
            ->assertRedirect(route('login'))
            ->assertSessionHasErrors('email');
        $this->assertGuest();

        // Signing in again does not get past the check either.
        $this->post('/login', ['email' => 'user@example.com', 'password' => 'password']);
        $this->get('/dashboard')->assertRedirect(route('login'));
        $this->assertGuest();

        // Nor does the extension token.
        $this->withToken($token)->getJson('/api/extension/ping')->assertStatus(403)->assertJson(['error' => 'account_disabled']);

        // Re-enabling restores access.
        $this->actingAs($admin)->post(route('admin.users.enable', $user))->assertSessionHas('success');
        $this->assertFalse($user->fresh()->isDisabled());
        $this->actingAs($user->fresh())->get('/dashboard')->assertOk();
    }

    public function test_administrators_cannot_be_disabled_from_the_panel(): void
    {
        $admin = $this->admin();
        $other = $this->admin();

        $this->actingAs($admin)->post(route('admin.users.disable', $admin))->assertSessionHas('error');
        $this->actingAs($admin)->post(route('admin.users.disable', $other))->assertSessionHas('error');

        $this->assertFalse($admin->fresh()->isDisabled());
        $this->assertFalse($other->fresh()->isDisabled());
        $this->assertSame(0, AdminAuditLog::count());
    }

    public function test_admin_can_revoke_an_extension_token(): void
    {
        $user = User::factory()->create();
        $token = $user->generateApiToken();

        $this->actingAs($this->admin())->post(route('admin.users.revoke-token', $user))->assertSessionHas('success');

        $this->assertFalse($user->fresh()->hasApiToken());
        $this->withToken($token)->getJson('/api/extension/ping')->assertUnauthorized();
        $this->assertSame(AdminAuditLog::TOKEN_REVOKED, AdminAuditLog::sole()->action);
    }

    public function test_users_page_lists_accounts(): void
    {
        $user = User::factory()->create(['name' => 'Siti Example']);
        $this->scanBy($user);

        $this->actingAs($this->admin())->get('/admin/users')
            ->assertOk()
            ->assertSee('Siti Example')
            ->assertSee('Admin (you)');

        $this->get('/admin/users?q=nobody-matches')->assertSee('No user matches that search.');
    }

    public function test_audit_log_is_append_only_and_tamper_evident(): void
    {
        $audit = app(AdminAudit::class);
        $admin = $this->admin();
        $audit->record($admin, AdminAuditLog::TOKEN_REVOKED, 'user', 5, ['user' => 'A']);
        $second = $audit->record($admin, AdminAuditLog::USER_DISABLED, 'user', 5, ['user' => 'A', 'reason' => '']);
        $audit->record($admin, AdminAuditLog::USER_ENABLED, 'user', 5, ['user' => 'A']);

        $this->assertTrue($audit->verify()['intact']);
        $this->assertSame(3, $audit->verify()['count']);

        try {
            $second->update(['actor_label' => 'Someone else']);
            $this->fail('An audit entry was changed.');
        } catch (LogicException) {
        }

        DB::table('admin_audit_logs')->where('id', $second->id)->update(['actor_label' => 'Someone else']);
        $this->assertSame(['intact' => false, 'broken_at' => 2], array_intersect_key($audit->verify(), ['intact' => 1, 'broken_at' => 1]));

        $this->actingAs($admin)->get('/admin/audit')
            ->assertOk()
            ->assertSee('Audit log has been tampered with');
    }

    public function test_artisan_command_grants_and_revokes_admin_rights(): void
    {
        $user = User::factory()->create(['email' => 'owner@example.com']);

        $this->artisan('pansheng:admin', ['email' => 'owner@example.com'])->assertSuccessful();
        $this->assertTrue($user->fresh()->isAdmin());

        $this->artisan('pansheng:admin', ['email' => 'owner@example.com', '--revoke' => true])->assertSuccessful();
        $this->assertFalse($user->fresh()->isAdmin());

        $this->artisan('pansheng:admin', ['email' => 'missing@example.com'])->assertFailed();

        $this->assertSame(
            [AdminAuditLog::ADMIN_GRANTED, AdminAuditLog::ADMIN_REVOKED],
            AdminAuditLog::orderBy('sequence')->pluck('action')->all(),
        );
        $this->assertSame(AdminAudit::CONSOLE, AdminAuditLog::first()->actor_label);
    }

    public function test_is_admin_cannot_be_set_through_the_profile_form(): void
    {
        $user = User::factory()->create();

        $this->actingAs($user)->patch('/profile', [
            'name' => 'New Name', 'email' => $user->email, 'is_admin' => true,
        ]);

        $this->assertFalse($user->fresh()->isAdmin());
    }
}
