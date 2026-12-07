Ghost Protocol - web fonts
==========================

The UI uses two open fonts (both SIL Open Font License 1.1):

  Wordmark / headings : Space Grotesk  (weights 400, 500, 700)
  Mono / code         : JetBrains Mono  (weights 400, 500)

How they are loaded
-------------------
index.html pulls them from Google Fonts:

  <link href="https://fonts.googleapis.com/css2?family=Space+Grotesk:wght@400;500;700&family=JetBrains+Mono:wght@400;500&display=swap" rel="stylesheet">

This is the ONLY external network dependency in the frontend.

Offline / air-gapped fallback
-----------------------------
Ghost Protocol is meant to run self-hosted and offline. If the Google Fonts
CDN is unreachable, the app still works: style.css declares robust fallback
stacks on --font-sans and --font-mono, so the browser falls back to the system
UI sans-serif and the system monospace. Nothing breaks; only the exact
wordmark typeface changes.

To ship the fonts locally instead of using the CDN:
  1. Download the Space Grotesk and JetBrains Mono .woff2 files from
     https://fonts.google.com (or the upstream GitHub repos) into this folder.
  2. Add @font-face rules to style.css pointing at /assets/fonts/<file>.woff2
     with the matching font-family/weight.
  3. Remove the Google Fonts <link> (and the two preconnect links) from
     index.html.

The logo SVGs themselves need no fonts installed: all text in them has already
been converted to outlines.
