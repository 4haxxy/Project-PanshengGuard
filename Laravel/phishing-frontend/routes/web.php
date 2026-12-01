<?php

use App\Http\Controllers\Admin;
use App\Http\Controllers\Auth\SocialiteController;
use App\Http\Controllers\DashboardController;
use App\Http\Controllers\EvidenceReportController;
use App\Http\Controllers\ExtensionDownloadController;
use App\Http\Controllers\HistoryController;
use App\Http\Controllers\PhishingController;
use App\Http\Controllers\ProfileController;
use Illuminate\Support\Facades\Route;

Route::get('/', [PhishingController::class, 'index'])->name('home');
Route::post('/analyze', [PhishingController::class, 'analyze'])->name('analyze');
Route::post('/share', [PhishingController::class, 'share'])->name('share');
Route::view('/about', 'about')->name('about');
Route::view('/privacy', 'privacy')->name('privacy');
Route::get('/extension', [ExtensionDownloadController::class, 'show'])->name('extension');
Route::get('/extension/download', [ExtensionDownloadController::class, 'download'])->name('extension.download');
Route::view('/app', 'mobile')->name('app');

// Public: reached from the QR code on a printed evidence report.
Route::get('/verify/{token}', [EvidenceReportController::class, 'verify'])
    ->where('token', '[A-Za-z0-9]{32}')
    ->middleware('throttle:30,1')
    ->name('evidence.verify');

Route::get('/auth/google/redirect', [SocialiteController::class, 'redirectToGoogle'])->name('auth.google');
Route::get('/auth/google/callback', [SocialiteController::class, 'handleGoogleCallback']);

Route::middleware(['auth', 'verified'])->group(function () {
    Route::get('/dashboard', [DashboardController::class, 'index'])->name('dashboard');
});

Route::middleware('auth')->group(function () {
    Route::get('/profile', [ProfileController::class, 'edit'])->name('profile.edit');
    Route::patch('/profile', [ProfileController::class, 'update'])->name('profile.update');
    Route::delete('/profile', [ProfileController::class, 'destroy'])->name('profile.destroy');

    // Credential for the browser extension.
    Route::post('/profile/api-token', [ProfileController::class, 'generateApiToken'])->name('profile.token.generate');
    Route::delete('/profile/api-token', [ProfileController::class, 'revokeApiToken'])->name('profile.token.revoke');

    Route::get('/history', [HistoryController::class, 'index'])->name('history');
    Route::get('/history/{scan}', [HistoryController::class, 'show'])->name('history.show');
    Route::delete('/history/{scan}', [HistoryController::class, 'destroy'])->name('history.destroy');
    Route::post('/history/{scan}/evidence-report', [EvidenceReportController::class, 'download'])
        ->middleware('throttle:10,1')
        ->name('history.evidence');
});

// Admin panel. Everyone who is not an administrator gets a 404.
Route::middleware(['auth', 'admin'])->prefix('admin')->name('admin.')->group(function () {
    Route::get('/', [Admin\DashboardController::class, 'index'])->name('dashboard');
    Route::get('/session', [Admin\SessionController::class, 'show'])
        ->middleware('throttle:30,1')
        ->name('session');
    Route::post('/integrity', [Admin\DashboardController::class, 'sweep'])
        ->middleware('throttle:6,1')
        ->name('integrity');

    Route::get('/threats', [Admin\ThreatController::class, 'index'])->name('threats');

    Route::get('/cases', [Admin\ScanController::class, 'index'])->name('scans.index');
    Route::get('/cases/{scan}', [Admin\ScanController::class, 'show'])->name('scans.show');

    Route::get('/users', [Admin\UserController::class, 'index'])->name('users.index');
    Route::post('/users/{user}/revoke-token', [Admin\UserController::class, 'revokeToken'])->name('users.revoke-token');
    Route::post('/users/{user}/disable', [Admin\UserController::class, 'disable'])->name('users.disable');
    Route::post('/users/{user}/enable', [Admin\UserController::class, 'enable'])->name('users.enable');

    Route::get('/audit', [Admin\AuditLogController::class, 'index'])->name('audit');
});

require __DIR__.'/auth.php';