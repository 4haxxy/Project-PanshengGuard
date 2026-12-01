{{--
    "Warn your family": the scan result as a message for WhatsApp or any app.

    Expects:
      $shareMs, $shareEn  the message in Malay and English (App\Support\ShareMessage)
      $shareWarning       bool, true for a phishing or suspicious email

    The message is shown in an editable box, so the user sees and can change
    exactly what is sent. public/js/share.js wires the buttons.
--}}
<section class="share-panel {{ $shareWarning ? 'is-warning' : '' }}" id="share" data-share
         data-share-ms="{{ $shareMs }}" data-share-en="{{ $shareEn }}">
    <div class="share-head">
        <div>
            <h3>
                <x-icon name="share" />
                {{ $shareWarning ? 'Warn your family and friends' : 'Share this result' }}
            </h3>
            <p>
                {{ $shareWarning
                    ? 'Scammers send the same email to many people. Share this warning in your family or office group.'
                    : 'Let others know this email checked out.' }}
                Domains are written as example[.]com so nobody opens them by tapping.
            </p>
        </div>
        <div class="share-lang" role="group" aria-label="Message language">
            <button type="button" data-share-lang="ms" aria-pressed="true">BM</button>
            <button type="button" data-share-lang="en" aria-pressed="false">EN</button>
        </div>
    </div>

    <label for="shareText" class="sr-only">Message to share</label>
    <textarea id="shareText" rows="9" data-share-text spellcheck="false">{{ $shareMs }}</textarea>

    <div class="share-buttons">
        <a class="btn btn-whatsapp" data-share-whatsapp href="https://wa.me/?text={{ rawurlencode($shareMs) }}" target="_blank" rel="noopener">
            <x-icon name="message-circle" />
            WhatsApp
        </a>
        {{-- Unhidden by share.js where the phone's own share menu exists. --}}
        <button type="button" class="btn btn-secondary" data-share-native hidden>
            <x-icon name="share" />
            Share&hellip;
        </button>
        <button type="button" class="btn btn-ghost" data-share-copy>
            <x-icon name="clipboard" />
            Copy text
        </button>
        <span class="share-status" data-share-status aria-live="polite"></span>
    </div>
</section>
