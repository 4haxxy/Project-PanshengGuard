<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        Schema::table('scans', function (Blueprint $table) {
            // [{host, trusted}] for each domain the email linked to. Hosts only:
            // never the path or query, which can carry one-time tokens.
            $table->json('link_hosts')->nullable();
        });
    }

    public function down(): void
    {
        Schema::table('scans', function (Blueprint $table) {
            $table->dropColumn('link_hosts');
        });
    }
};
