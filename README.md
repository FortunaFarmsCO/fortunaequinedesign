# Fortuna Equine Design

Static site for FortunaEquineDesign.com, published by Cloudflare Pages on every push to main.

- index.html: the whole page
- img/: photos, icons and the share image (og.jpg)
- robots.txt, sitemap.xml, site.webmanifest, favicon.ico

## Private photo page (/private)

- /private/ shows photos to anyone with the viewing password; /private/manage/ (manager password) uploads, orders, captions and deletes them.
- Photos and their order live in Cloudflare KV, not in this repo. Code: functions/private/_middleware.js.
- Cloudflare Pages settings needed (Production): KV binding `PHOTOS`, secrets `VIEW_PASSWORD` and `ADMIN_PASSWORD`. Without all three the page shows "not set up yet".
- Changing a password signs everyone out who used the old one.
