<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        Schema::table('scans', function (Blueprint $table) {
            // For a scan of an uploaded .eml file: sender checks (SPF, DKIM,
            // DMARC, mismatched addresses), attachments (name, type, size,
            // SHA-256, warnings, VirusTotal), pictures and QR codes. Never the
            // contents of an attachment.
            $table->json('eml_report')->nullable();
        });
    }

    public function down(): void
    {
        Schema::table('scans', function (Blueprint $table) {
            $table->dropColumn('eml_report');
        });
    }
};
