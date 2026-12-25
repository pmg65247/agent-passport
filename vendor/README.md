# vendor/

Third-party code served with the site, with its licence.

## qrcode.js

- Library: **qrcode-generator** 1.4.4 by Kazuhiko Arase
- Source: https://unpkg.com/qrcode-generator@1.4.4/qrcode.js (npm package `qrcode-generator`)
- Licence: MIT (see `vendor/qrcode-LICENSE.txt`, Copyright (c) 2009 Kazuhiko Arase)
- Used by: `js/upgrades.js`, to draw the QR code on the printable passport card (`qr.createSvgTag`).
  The QR holds only the public URL of a passport file. No secret is ever put in a QR code.

The file is loaded as a classic script (`<script src="vendor/qrcode.js"></script>` in `index.html`)
and exposes the global `qrcode(typeNumber, errorCorrectionLevel)`. It makes no network requests.

When the repository is re-hydrated by CI and `vendor/qrcode.js` is missing, the workflow downloads
the same file from the same pinned URL and checks its size (56694 bytes).
