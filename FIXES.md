# Errors found and fixed

The original bundle had no Python syntax errors. The problems were a
missing deployment file, retired AI models, silent failures, and
security holes in the scanner itself.

## Deployment blockers

1. Missing Dockerfile. render.yaml and the README both said Render
   builds a Dockerfile, but no Dockerfile was included, so the Docker
   deploy could not build. Added a Dockerfile that installs Python
   dependencies, copies the Nuclei binary from the official Nuclei
   image, pre-downloads Nuclei templates, runs as a non-root user, and
   binds to the PORT that Render injects.
2. Deprecated render.yaml fields. Changed env: docker to
   runtime: docker and autoDeploy: true to autoDeployTrigger: commit.
3. Nuclei was never installed anywhere. Safe and Active modes checked
   for the binary and silently did nothing when it was absent, so users
   got a passive-only result that looked complete. Nuclei is now in the
   image, and if it is ever missing the scan returns an explicit warning
   finding instead of pretending.
4. Old dependency pins with known fixes available. Bumped requests,
   jinja2, and python-multipart.

## AI provider errors

5. Retired default models. Gemini 1.5 Flash and Claude 3.5 Haiku were
   retired, and the OpenAI default was about to shut down, so AI
   explanations would fail even with a valid key. Defaults updated.
6. Gemini API key was placed in the request URL. Keys in URLs leak into
   logs and exception messages. The key now goes in the x-goog-api-key
   header.
7. Raw AI exceptions were returned to the browser. With the Gemini key
   in the URL, that could expose the key. Errors are now logged
   server-side and users see a generic unavailable message.
8. AI env vars were read once at import time. They are now read when
   needed, so config changes are picked up correctly.
9. AI priority and Nuclei severity were inserted into HTML class
   attributes without validation. A crafted value could break out of
   the attribute. Both are now checked against an allowlist in the
   backend and the frontend.
10. Finding text from the scanned site was sent to the AI without
    length limits or an instruction to treat it as untrusted data.
    Fields are truncated and the prompt now says to treat them as data.

## Scanner logic errors

11. SSRF hole. Anyone could scan localhost, private network addresses,
    or the cloud metadata address through your server. Targets are now
    validated as public http or https addresses, DNS results are
    checked, embedded credentials are rejected, and redirects are
    followed manually with every hop re-validated.
12. Scans could get stuck forever. run_scan had no top-level error
    handling, so one unexpected exception left the status on running or
    explaining and the page polled forever. Failures now set status to
    failed with a user-safe error, and the page stops polling after
    about 7 minutes.
13. No abuse limits. Anyone could launch unlimited Active Nuclei scans
    through your Render instance. Added a permission confirmation,
    a per-IP rate limit, a concurrent scan limit, and expiry of old
    scans so the in-memory store cannot grow forever.
14. Safe mode was not actually safe. It filtered by severity only, and
    high-severity templates can still be intrusive. Safe and Active now
    exclude templates tagged intrusive, dos, and fuzz, and run with a
    lower rate limit and concurrency.
15. Nuclei failures were silent. A non-zero exit with no findings now
    produces a scanner_error finding, and stderr is logged server-side
    instead of being shown to users.
16. Broken HTTPS certificates produced only a generic connection
    error and no header checks. A certificate failure is now reported
    as a high-severity TLS finding, then headers are still checked.
17. Header checks had false positives and blind spots. HSTS was
    flagged on plain HTTP, X-Frame-Options was flagged even when CSP
    frame-ancestors already protected the page, header values were not
    checked, and SameSite cookies were ignored. All fixed, with
    severities adjusted so minor headers are not all medium.
18. URL handling bugs. Uppercase HTTPS was treated as a hostname,
    empty input became https://, and invalid ports or missing
    hostnames were not rejected. URLs are now normalized and validated
    in one place.
19. Template path depended on the working directory, and the
    TemplateResponse call used the old argument order. The path is now
    resolved from the app folder and the current signature is used.
20. The scanner site itself sent no security headers. It now sends
    CSP, nosniff, frame protection, referrer policy, and permissions
    policy. Inline CSS and JS were moved into static files so the CSP
    does not need unsafe-inline. API docs endpoints are disabled.

## Frontend errors

21. Polling used setInterval, so slow requests could overlap, and it
    never handled HTTP errors, failed scans, or network loss. Polling
    is now sequential with error handling and a time limit.
22. FastAPI validation errors were not displayed because the page only
    read data.error. It now reads error and detail.
23. Findings were sorted in place, mutating the API data. The page now
    sorts a copy and renders Nuclei references as safe links.

## Known limits that remain

- Scan state is in memory. Restarting the service loses scan results,
  and running more than one instance would break polling. Use Redis or
  a database before scaling out.
- DNS rebinding cannot be fully stopped at the application layer
  without IP pinning. Block private ranges at the egress level for a
  serious public deployment.
- A checkbox cannot prove permission. It records intent and stops
  casual misuse, but it is not authorization.

## Added deep checks

- Rate-limit checks for login, OTP, and password reset, with a capped
  Active-mode invalid-login probe using a fake test account.
- Finance checks for exposed payment secret keys, client-controlled
  amount fields, raw card forms, payment-page CSP, and
  unauthenticated wallet, balance, transaction, and payment APIs.
- Admin checks that separate accessible-without-login admin pages from
  public admin login pages and correctly protected admin routes, with
  a missing-path baseline to avoid single-page-app false positives.
- Exposed password-hash detection for bcrypt, Argon2, scrypt, PBKDF2,
  crypt formats, and labeled weak hex hashes, always redacted.
- Request-sender verification checks for CSRF tokens, CORS origin
  handling, webhook signature rejection, external form actions, token
  storage, and unauthenticated private APIs.
- Admin-creation checks for public setup or admin-registration pages,
  visitor-controlled role fields, and client code sending an admin
  role. The scanner never creates an account.

## Added bad-user AI explanations

- AI prompt now returns `bad_user_can` for each finding: plain-English
  bad actions a bad user could do on the app because of that finding.
- AI also returns one overall `bad_user_summary` with headline, bad
  actions, worst case, and fix-first list.
- Scanner stores the summary as `ai_bad_user_summary` and the page
  shows it in a "What a bad user can do on this app" panel.
- Scanner-rules fallback fills the same panel when AI is not configured
  or the provider fails, so the feature still works without an AI key.
- AI actions are cleaned, deduplicated, length-limited, and obvious
  payload or command text is filtered out before display.

## Static-site false positives

- A static countdown page was getting medium header findings and
  bad-user text about logged-in users, payments, and uploads that the
  page does not have. Page surface classification now downgrades header
  items on static and low-sensitivity pages and labels them hardening.
- Versionless Server headers, non-session cookies, external contact
  forms, newsletter CSRF, public admin links, CORS reflection without
  credentials, generic public JSON, and unauthenticated API replies
  were all over-reported. Severities and detection were tightened.
- Active mode no longer reports "no login form found" as a finding on
  sites with no login.
- Generic Nuclei header and tech-detection duplicates are filtered so
  they do not repeat the built-in checks.
