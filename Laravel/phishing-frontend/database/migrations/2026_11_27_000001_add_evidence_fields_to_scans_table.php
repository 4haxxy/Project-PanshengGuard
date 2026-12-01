<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

/**
 * Evidence capture for the chain-of-custody report.
 *
 * The full email is still never stored. What is kept is its SHA-256, so the
 * person holding the original can later prove that their copy is the one that
 * was analysed. The seal is a SHA-256 over the stored findings: if a row is
 * edited afterwards, recomputing the seal no longer matches.
 *
 * Every column is nullable because scans made before this migration have no
 * evidence hash. They are sealed later, the first time someone asks for their
 * report, and the report says so.
 */
return new class extends Migration
{
    public function up(): void
    {
        Schema::table('scans', function (Blueprint $table) {
            // Random, unguessable id used in the public verification link.
            $table->string('verify_token', 40)->nullable()->unique()->after('session_id');

            $table->char('evidence_sha256', 64)->nullable()->after('email_snippet');
            $table->unsignedInteger('evidence_bytes')->nullable()->after('evidence_sha256');
            // Where the email came from: "web" (pasted on the site) or "extension" (Gmail).
            $table->string('evidence_source', 20)->nullable()->after('evidence_bytes');

            $table->char('seal_sha256', 64)->nullable()->after('clean_tokens');
            $table->timestamp('sealed_at')->nullable()->after('seal_sha256');
        });
    }

    public function down(): void
    {
        Schema::table('scans', function (Blueprint $table) {
            $table->dropUnique(['verify_token']);
            $table->dropColumn([
                'verify_token', 'evidence_sha256', 'evidence_bytes',
                'evidence_source', 'seal_sha256', 'sealed_at',
            ]);
        });
    }
};
