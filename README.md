# Web Vulnerability Scanner (with AI explanations)

FastAPI web security scanner. Passive checks plus optional Nuclei
integration plus AI plain-English explanations of how each finding could
be misused.

See FIXES.md for the errors found in the original bundle and what changed.

## Deploy on Render

1. Push this folder to a GitHub repo. The repo root must contain
   `render.yaml`, `Dockerfile`, `requirements.txt`, and the `app` folder.
2. Render, then New, then Blueprint, then connect the repo.
   A plain Web Service also works if you choose Docker manually, but the
   Blueprint reads `render.yaml` for you.
3. Render builds the `Dockerfile`. That image includes Python, the app,
   the Nuclei binary, and pre-downloaded Nuclei templates.
4. In the Render dashboard, add env vars:

   | Key | Value | Notes |
   |---|---|---|
   | `AI_PROVIDER` | `openai` / `anthropic` / `gemini` | which provider |
   | `AI_API_KEY` | your key | server-side only |
   | `AI_MODEL` | optional | leave empty to use the current default |

   Current defaults: OpenAI `gpt-6-luna`, Anthropic
   `claude-haiku-4-5-20251001`, Gemini `gemini-3.5-flash-lite`.
   Model names retire over time, so set `AI_MODEL` if a provider changes
   its lineup again.

5. Re-deploy. Open your app URL.

## Run locally

```bash
pip install -r requirements.txt
uvicorn app.main:app --reload --port 8000
```

Passive mode works without Nuclei. Safe and Active modes need the
`nuclei` binary on your PATH, or just use the Docker image:

```bash
docker build -t web-vuln-scanner .
docker run --rm -p 8000:8000 web-vuln-scanner
```

## Without AI env vars

The scanner still works. Findings show normally and AI explanations are
skipped.

## Scan modes

- Passive: header, cookie, TLS, and transport checks, plus page-content
  checks for finance secrets, exposed password hashes, CSRF tokens,
  admin-creation role fields, and login or OTP rate-limit surface.
  Redirects are followed manually, maximum 5, and every hop must stay
  on a public address.
- Safe: Passive plus admin-page checks, sensitive-file checks,
  unauthenticated API checks, admin-creation page checks, and Nuclei
  critical, high, and medium templates. Nothing is submitted.
- Active: Safe plus a capped invalid-login rate-limit probe, a CORS
  sender check, an unsigned-webhook sender check, and broader Nuclei
  severities.

Safe and Active always exclude Nuclei templates tagged `intrusive`,
`dos`, and `fuzz`. Severity filtering alone does not make a template
safe to run from a public web app.

## Deep checks

Findings now carry a category so finance, admin, and rate-limit issues
are easy to spot.

- Rate limit: finds login, OTP, and password-reset forms. Active mode
  sends up to 8 invalid login attempts with a fake test account
  (`RATE_LIMIT_PROBE_ATTEMPTS`, hard maximum 10) and reports whether a
  429, Retry-After, lockout, delay message, or CAPTCHA appeared. It
  never tries a password list or a real username.
- Finance: finds live payment secret keys in frontend code, test keys,
  hidden amount or currency fields the browser controls, amounts in
  URLs, raw card forms, payment pages without CSP, mixed content on
  payment pages, finance API endpoints, and unauthenticated wallet,
  balance, transaction, or payment APIs. It never submits or tampers
  with a payment.
- Admin check: probes common admin routes without logging in and
  separates three cases: admin page accessible without login
  (critical), admin login publicly reachable (protect it), and admin
  routes correctly redirecting to login or returning 401/403. A random
  missing-path baseline prevents single-page-app fallbacks from being
  reported as exposed admin pages.
- Password hash: detects exposed bcrypt, Argon2, scrypt, PBKDF2,
  sha512crypt, md5crypt, and labeled MD5, SHA-1, or SHA-256 password
  hashes in pages, API responses, and exposed backup or SQL files.
  Hash values are redacted in findings and are never cracked.
- Verification of request sender: checks CSRF tokens on
  state-changing forms, sensitive forms using GET, login or payment
  forms posting to another host, auth tokens in web storage, CORS
  wildcard or reflected origins with credentials, webhook endpoints,
  and unauthenticated private APIs. Active mode also sends one clearly
  marked webhook test event with an invalid signature and checks that
  the receiver rejects it.
- Prevent hacker creating admin: finds public admin-registration,
  setup, and install pages, registration forms with visitor-controlled
  role or is_admin fields, and client code that sends an admin role.
  No admin account is ever created by the scan.

To prevent admin creation by a hacker in your own app: the server must
ignore any role sent by the browser, every new signup starts as a
normal user, only an existing admin with MFA can promote or create an
admin, setup routes are disabled after installation, and every admin
creation is audit logged and alerted. For sender verification: verify
CSRF tokens and Origin on state-changing requests, verify webhook
signatures with the raw body before trusting an event, allowlist CORS
origins, and check authentication plus ownership on every private API.

## What a bad user can do

The AI now explains the damage in plain English, not only the technical
finding. Every scan returns `ai_bad_user_summary`, and the page shows a
panel titled "What a bad user can do on this app" with:

- A headline saying how serious the bad-user risk looks.
- Up to 6 bad actions across the whole app, such as creating an admin
  account, viewing wallet or balance data without login, trying many
  passwords, faking a payment webhook, paying the wrong amount, or
  recovering weak passwords from exposed hashes.
- The worst realistic case.
- What to fix first.

Each finding also gets `bad_user_can`, shown under the AI explanation as
"What a bad user can do". The AI is instructed to describe damage and
abuse only, with conditional language when a finding does not prove the
abuse works. It must not give exploit code, payloads, tools, commands,
or step-by-step hacking instructions.

If AI is not configured, or the AI provider fails, scanner rules fill
the same panel from the findings and label it "Based on scanner
findings". With AI configured, the panel is labeled "AI summary".

## Built-in abuse limits

- Only public http and https targets. Localhost, private IPs, cloud
  metadata addresses, internal hostnames, and URLs with embedded
  credentials are rejected. Redirects to non-public addresses are blocked.
- The user must confirm they own the site or have permission to test it.
- Maximum 2 scans running at once by default.
- Maximum 5 scans per IP every 10 minutes by default.
- Finished scans are deleted from memory after 1 hour.

Note on DNS rebinding: the target hostname is resolved and checked
before scanning, and redirect hops are re-checked, but a hostile DNS
server with a zero TTL could still answer differently on the second
lookup. For a serious public deployment, also block private address
ranges at the network or egress firewall level.

## Cost

AI explanations are batched into one API call per scan, top 15 findings.
Check your provider pricing page for current per-token prices, because
model prices change when models retire.

## Safety

AI is instructed to explain concepts, not provide exploit payloads.
The API key is used server-side only, sent in a header, and never sent
to the browser. Provider errors are logged server-side and shown to
users only as a generic unavailable message.

## Legal

Only scan websites you own or have explicit written permission to test.

## Static-site context

The scanner now classifies the page before scoring headers. If no login,
payment, account form, finance/auth API, or session cookie is found, the
page is treated as static or low sensitivity:

- Missing CSP, nosniff, clickjacking, referrer, and permissions headers
  become low or info hardening suggestions, not medium vulnerabilities.
- A versionless Server header such as `Server: Vercel` is not reported.
- Analytics and preference cookies are separated from session cookies.
- The bad-user panel does not invent logged-in, payment, or upload
  scenarios for header hardening items on a static page.
- Generic Nuclei duplicates of the built-in header checks, plus tech and
  WAF detection, are filtered out.
- Contact and newsletter forms, external form services, and APIs that
  reply `{"authenticated": false}` no longer produce generic findings.

Login, payment, wallet, admin, and session pages keep the stronger
severities.
