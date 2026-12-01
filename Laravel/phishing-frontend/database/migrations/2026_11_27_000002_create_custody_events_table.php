<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

/**
 * The chain-of-custody log: one row per thing that happened to a scan's
 * evidence (acquired, analysed, sealed, report exported, report verified).
 *
 * Rows are only ever added. Each one stores the hash of the row before it,
 * and the first row points at the scan's seal, so editing or removing any
 * row breaks every hash after it.
 *
 * The rows go when their scan is deleted: the owner's right to remove their
 * data comes before keeping the log.
 */
return new class extends Migration
{
    public function up(): void
    {
        Schema::create('custody_events', function (Blueprint $table) {
            $table->id();
            $table->foreignId('scan_id')->constrained()->cascadeOnDelete();
            $table->unsignedInteger('sequence');
            $table->string('action', 40);

            // The account that acted, when there is one. The hash covers
            // actor_label rather than user_id, so deleting that account later
            // (which nulls user_id) does not break the chain.
            $table->foreignId('user_id')->nullable()->constrained()->nullOnDelete();
            $table->string('actor_label');
            $table->string('channel', 20)->nullable();
            $table->json('details')->nullable();
            $table->timestamp('occurred_at');

            $table->char('prev_hash', 64);
            $table->char('hash', 64);

            $table->unique(['scan_id', 'sequence']);
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('custody_events');
    }
};
