# Fortuna Equine Design

Static site for FortunaEquineDesign.com, published by Cloudflare Pages on every push to main.

- index.html: the whole page
- img/: photos, icons and the share image (og.jpg)
- robots.txt, sitemap.xml, site.webmanifest, favicon.ico

## Private photo page (/photos)

- /photos/ shows photos to anyone with a current viewer password; /photos/manage/ (manager password) uploads, orders, captions and deletes photos, and creates viewer passwords (one per person, each with its own expiry date, default 30 days).
- Photos and their order live in Cloudflare KV, not in this repo. Code: functions/photos/_middleware.js.
- Cloudflare Pages settings needed (Preview and Production): KV binding `PHOTOS`, secret `ADMIN_PASSWORD`. Without both the page shows "not set up yet".
- Changing a password signs everyone out who used the old one.
