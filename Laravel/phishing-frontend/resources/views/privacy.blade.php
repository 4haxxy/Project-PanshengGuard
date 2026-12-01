@extends('layouts.site')

@section('title', 'Privacy policy — PanshengGuard')

@section('content')

<div class="container">
    <header class="page-head">
        <div class="eyebrow">Privacy</div>
        <h1 style="max-width: 18ch;">Privacy policy</h1>
        <p class="lead">
            What PanshengGuard keeps when you use it, why it keeps it, and how to remove it.
            Last updated 2 December 2026.
        </p>
    </header>

    <div class="page-body">
        <section class="split reveal">
            <div>
                <div class="eyebrow">01</div>
                <h2>Your account</h2>
            </div>
            <div class="split-body">
                <p>
                    An account holds your name, your email address and your analysis history. If you register
                    with a password, only a one-way hash of it is stored.
                </p>
                <p>
                    If you sign in with Google, Google shares your name, email address, profile picture link and
                    account ID with PanshengGuard. They are used only to create your account and sign you in.
                    Google sign-in does not give PanshengGuard access to your Gmail or to any other Google data.
                </p>
            </div>
        </section>

        <section class="split reveal">
            <div>
                <div class="eyebrow">02</div>
                <h2>Emails you analyse</h2>
            </div>
            <div class="split-body">
                <p>
                    Emails are analysed on PanshengGuard&rsquo;s own server. Email addresses, phone numbers and
                    card numbers are masked before analysis. Each analysis stores:
                </p>
                <ul class="def-list">
                    <li><strong>Excerpt</strong><span>The first 200 characters of the email, masked</span></li>
                    <li><strong>Word list</strong><span>The words the model read: lower case, masked, without numbers, punctuation or common words</span></li>
                    <li><strong>Result</strong><span>The verdict, scores, matched techniques, link results and tips</span></li>
                    <li><strong>Linked domains</strong><span>The domain names the email links to, such as example.com, without the rest of each address</span></li>
                    <li><strong>Evidence hash</strong><span>A SHA-256 fingerprint of the full email. It proves which email was analysed but cannot be turned back into the text</span></li>
                    <li><strong>Custody log</strong><span>When the analysis was made, sealed, exported as a report, verified or opened by an administrator</span></li>
                </ul>
                <p style="margin-top: 16px;">
                    If you upload the original email as an <strong>.eml file</strong>, the file and its attachments
                    are read in memory and not kept. Attachments are never run or displayed: PDFs are read only for
                    their links and warning signs, and pictures only for QR codes. The analysis also stores the
                    SHA-256 of the whole file; each attachment&rsquo;s name, type, size and SHA-256; the sender&rsquo;s
                    name and domain (not the full address); the SPF, DKIM and DMARC results; the sending
                    server&rsquo;s IP address; and the domains linked from QR codes and PDF attachments.
                </p>
                <p>
                    Analyses made without an account are stored with an anonymous session reference and no name or
                    email address. If you then sign in in the same browser, they move into your account.
                </p>
            </div>
        </section>

        <section class="split reveal">
            <div>
                <div class="eyebrow">03</div>
                <h2>Link checks</h2>
            </div>
            <div class="split-body">
                <p>
                    When link checking is on, as it is by default on the website and in the Gmail extension, the
                    links found in the email are sent to VirusTotal to check their reputation, and the server&rsquo;s
                    log records which links were found. For a whole email file (uploaded, or sent by the
                    extension&rsquo;s full check), the SHA-256 fingerprints of its attachments are looked up too; the
                    attachments themselves are never uploaded. Nothing else from the email is sent to VirusTotal.
                </p>
            </div>
        </section>

        <section class="split reveal">
            <div>
                <div class="eyebrow">04</div>
                <h2>Gmail extension</h2>
            </div>
            <div class="split-body">
                <p>
                    The extension reads a message only when you press its scan button, and sends it to PanshengGuard
                    with your extension token.
                </p>
                <p>
                    With the <strong>full check</strong> on, as it is by default, the extension asks Gmail for the
                    original message, the same file as Gmail&rsquo;s &ldquo;Download message&rdquo;, attachments
                    included. It is analysed and stored exactly as an uploaded .eml file is (see above): read in memory
                    and not kept.
                </p>
                <p>
                    With the full check turned off in the extension&rsquo;s settings, or when Gmail does not hand over
                    the original, it sends the message&rsquo;s text and the sender&rsquo;s address instead. The
                    sender&rsquo;s address is used for the check and is not stored.
                </p>
                <p>
                    With <strong>Check with VirusTotal</strong> on, as it is by default, links and attachment
                    fingerprints are checked with VirusTotal as described under Link checks. Turn it off in the
                    extension&rsquo;s settings to skip it. Only a hash of your extension token is kept.
                </p>
            </div>
        </section>

        <section class="split reveal">
            <div>
                <div class="eyebrow">05</div>
                <h2>Cookies and connections</h2>
            </div>
            <div class="split-body">
                <p>
                    PanshengGuard sets only the cookies it needs to work: your session, form protection, and a
                    &ldquo;remember me&rdquo; cookie that keeps you signed in. While a session is active, the server
                    stores it with your IP address and browser type. Your light or dark theme choice is saved in
                    your own browser. There are no adverts, analytics or tracking cookies.
                </p>
                <p>
                    The site is delivered through Cloudflare, and its fonts are loaded from Google Fonts, so your
                    browser also connects to those services.
                </p>
            </div>
        </section>

        <section class="split reveal">
            <div>
                <div class="eyebrow">06</div>
                <h2>Sharing</h2>
            </div>
            <div class="split-body">
                <p>
                    PanshengGuard&rsquo;s administrators can see account names and email addresses, and the masked
                    excerpt and result of each analysis, to run and protect the service. Each time an administrator
                    opens an analysis, it is recorded in that analysis&rsquo;s custody log, which you can see in your
                    history. Administrators&rsquo; own actions are kept in a separate log they cannot edit.
                </p>
                <p>
                    When someone analyses an email that is very similar to ones analysed before, their report says how
                    many times it has been reported, by how many people, and since when. It never says who reported it
                    or shows anything from their emails.
                </p>
                <p>
                    Your data is not sold, rented or used for advertising, and it is not shared beyond the services
                    named on this page. PanshengGuard&rsquo;s use of information received from Google APIs adheres
                    to the
                    <a href="https://developers.google.com/terms/api-services-user-data-policy" target="_blank" rel="noopener">Google API Services User Data Policy</a>,
                    including the Limited Use requirements.
                </p>
            </div>
        </section>

        <section class="split reveal">
            <div>
                <div class="eyebrow">07</div>
                <h2>Deleting your data</h2>
            </div>
            <div class="split-body">
                <p>
                    You can delete any analysis from your history. Deleting your account in Settings permanently
                    removes the account and every analysis in it. If you signed in with Google, you can also remove
                    PanshengGuard from your Google account at
                    <a href="https://myaccount.google.com/connections" target="_blank" rel="noopener">myaccount.google.com/connections</a>.
                </p>
            </div>
        </section>
    </div>
</div>

@endsection
