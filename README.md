# NDX Server Admin Deck (Railway.com)

Firebase ke bina complete self-hosted Admin Panel + REST API + Live SSE Sync.

## Features (All Firebase Options Included)
- **Dashboard & User Keys**: Generate random/custom key, Single vs Unlimited device lock, timer (`seconds/minutes/hours/days/months/lifetime`, starts on first login), Freeze/Unfreeze, Reset Device, Delete, Live Countdown.
- **Functions Tab**: Multi-step Search & Replace config entries, game target selector, Freeze/Unfreeze, Delete.
- **Settings Tab**:
  - Live Security Switches (`floatingControl`, `floatingStealth`, `loginStealth`)
  - Theme, Design & Colors (5 presets + custom pickers + radius/stroke + live preview)
  - Brand Image (file upload or URL), Name, Subtitle, Button, Footer, Tab names
  - Notification (Enabled/Disabled, Title, Message)
  - Forceful Update (Required/Optional, Version, Download URL)
  - Promo Link (Button Label, URL)
- **Links Tab**: Saved configurations summary with Freeze / Edit / Delete.
- **API Modal**: Copyable Railway REST endpoint docs + live base URL.
- **Optional Password Protection**: Set `ADMIN_PASSWORD` in Railway Variables to lock the Admin Panel.

## Deploy on Railway.com
1. Zip extract karke saari files ek **GitHub repo** mein upload karo (`package.json`, `server.js`, `railway.json`, `public/index.html`).
2. [railway.com](https://railway.com) pe jao -> **New Project** -> **Deploy from GitHub Repo**.
3. **Variables** tab mein (optional, recommended):
   - `ADMIN_PASSWORD` = apna strong password
   - `DATA_DIR` = `/app/data` (agar Railway Volume mount karo)
4. **Storage / Volume** (recommended so restarts pe data safe rahe):
   - Mount path: `/app/data`
5. **Settings -> Networking -> Generate Domain** pe click karke apna live URL le lo!

## Android App API Endpoints
- `GET  /api/health`
- `GET  /api/public/config`
- `GET  /api/public/functions`
- `POST /api/auth/verify` body: `{ "key": "...", "deviceId": "...", "deviceName": "...", "deviceVersion": "...", "buildId": "..." }`
