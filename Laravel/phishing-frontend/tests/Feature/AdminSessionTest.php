<?php

namespace Tests\Feature;

use App\Http\Middleware\EnforceAdminSession;
use App\Models\AdminAuditLog;
use App\Models\User;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Http;
use Tests\TestCase;

class AdminSessionTest extends TestCase
{
    use RefreshDatabase;

    protected function setUp(): void
    {
        parent::setUp();

        config(['admin.idle_minutes' => 15]);
        Http::fake(['*/api/health' => Http::response(['status' => 'ok', 'model_loaded' => true])]);
    }

    private function admin(array $attributes = []): User
    {
        $admin = User::factory()->create($attributes);
        $admin->forceFill(['is_admin' => true])->save();

        return $admin;
    }

    public function test_an_idle_administrator_is_signed_out_and_it_is_audited(): void
    {
        $admin = $this->admin();

        $this->actingAs($admin)->get('/admin')->assertOk();

        $this->travel(14)->minutes();
        $this->get('/admin')->assertOk();

        // Activity restarts the clock: 14 + 14 minutes in total, never 15 idle.
        $this->travel(14)->minutes();
        $this->get('/admin/cases')->assertOk();

        $this->travel(15)->minutes();
        $this->get('/admin/users')
            ->assertRedirect(route('login'))
            ->assertSessionHasErrors('email');
        $this->assertGuest();

        $entry = AdminAuditLog::sole();
        $this->assertSame(AdminAuditLog::SESSION_ENDED, $entry->action);
        $this->assertSame('No activity for 15 minutes', $entry->details['reason']);
        $this->assertSame($admin->id, $entry->user_id);

        // Signing in again goes back to the page that timed out.
        $this->post('/login', ['email' => $admin->email, 'password' => 'password'])
            ->assertRedirect(url('/admin/users'));
    }

    public function test_ordinary_accounts_are_not_timed_out(): void
    {
        $user = User::factory()->create();

        $this->actingAs($user)->get('/dashboard')->assertOk();
        $this->travel(60)->minutes();
        $this->get('/dashboard')->assertOk();

        $this->assertAuthenticatedAs($user);
        $this->assertSame(0, AdminAuditLog::count());
    }

    public function test_administrators_get_no_remember_me_cookie(): void
    {
        $admin = $this->admin(['email' => 'admin@example.com']);
        $user = User::factory()->create(['email' => 'user@example.com']);
        $recaller = Auth::guard('web')->getRecallerName();

        $this->post('/login', ['email' => 'admin@example.com', 'password' => 'password', 'remember' => 'on'])
            ->assertCookieExpired($recaller);
        $this->assertAuthenticatedAs($admin);

        $this->post('/logout');

        $this->post('/login', ['email' => 'user@example.com', 'password' => 'password', 'remember' => 'on'])
            ->assertCookieNotExpired($recaller);
        $this->assertAuthenticatedAs($user);
    }

    public function test_a_remember_me_cookie_does_not_sign_an_administrator_in(): void
    {
        $admin = $this->admin();
        $admin->forceFill(['remember_token' => 'remembered-token'])->save();
        $recaller = Auth::guard('web')->getRecallerName();

        $this->withCookie($recaller, $admin->id . '|remembered-token|' . $admin->getAuthPassword())
            ->get('/admin')
            ->assertRedirect(route('login'));

        $this->assertGuest();
        $this->assertSame('Remember-me cookie refused', AdminAuditLog::sole()->details['reason']);
    }

    public function test_the_countdown_can_peek_without_keeping_the_session_alive(): void
    {
        $this->actingAs($this->admin())->get('/admin')->assertOk();

        $this->travel(10)->minutes();
        $this->getJson('/admin/session', [EnforceAdminSession::PEEK_HEADER => '1'])
            ->assertOk()
            ->assertJson(['remaining' => 5 * 60, 'limit' => 15 * 60]);

        // The peek did not count as activity, so five more minutes ends it.
        $this->travel(5)->minutes();
        $this->getJson('/admin/session', [EnforceAdminSession::PEEK_HEADER => '1'])
            ->assertUnauthorized()
            ->assertJson(['signed_out' => true, 'login' => route('login')]);
        $this->assertGuest();
    }

    public function test_a_keepalive_request_restarts_the_clock(): void
    {
        $this->actingAs($this->admin())->get('/admin')->assertOk();

        $this->travel(10)->minutes();
        $this->getJson('/admin/session')->assertOk()->assertJson(['remaining' => 15 * 60]);

        $this->travel(10)->minutes();
        $this->get('/admin')->assertOk();
    }

    public function test_admin_pages_carry_the_countdown_settings(): void
    {
        config(['admin.idle_minutes' => 1]);

        $this->actingAs($this->admin())->get('/admin')
            ->assertOk()
            ->assertSee('<meta name="admin-idle" content="60">', false)
            ->assertSee(route('admin.session'), false);
    }
}
