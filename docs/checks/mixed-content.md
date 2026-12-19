# Mixed content

Module: `nightwatch/checks/mixed_content.py` · coverage key `mixed-content`

**Tests:** whether the HTTPS landing page embeds sub-resources over plain `http://`.

**Does not test:** pages other than `/`; resources loaded by JavaScript or CSS (`@import`, `url()`); content after the first 512 KiB (the coverage row says `truncated: true` then). Plain `<a href="http://…">` links are navigation, not mixed content, and are ignored.

**Requests:** none extra – the HTML of the `GET https://<host>/` the web scan already sends is parsed with `html.parser` (body cap raised from 4 KiB to 512 KiB for HTTPS landing pages).

| Finding | Severity | Elements |
|---|---|---|
| `nw.mixed_content_active` | high | `<script src>`, `<iframe src>`, `<frame src>`, `<embed src>`, `<object data>`, `<form action>`, `<link rel=stylesheet>`, `<link rel=preload as=script/style>` |
| `nw.mixed_content_passive` | medium | `<img src>`, `<video src/poster>`, `<audio src>`, `<source src>`, `<track src>`, `<link rel=icon>` |

Form targets count as active: a login form posting to `http://` sends the password in clear text.

**Standards:** BSI APP.3.1, CON.10 · ISO A.8.24, A.8.26 · NIST PR.DS-02.
