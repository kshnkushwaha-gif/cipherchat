# Deploying CipherChat on Render

Render automatically provides **HTTPS** (`https://`) and **Secure WebSockets** (`wss://`) out of the box, which enables browser Web Crypto (E2EE), WebRTC video/voice calls, voice recording, and Web Push notifications.

## Steps to Deploy
1. Push this repository to **GitHub** or **GitLab**:
   ```bash
   git remote add origin https://github.com/<your-username>/cipherchat.git
   git push -u origin main
   ```
2. Go to **[Render Dashboard](https://dashboard.render.com/)** → **New +** → **Blueprint** and select your `cipherchat` repository.
3. Render reads `render.yaml` automatically and deploys the service.
4. Once deployed, copy your Render URL (e.g., `https://cipherchat-xxxx.onrender.com`) and set `BASE_URL` in Render's **Environment** tab (required for Google/Yahoo OAuth callbacks).
5. *(Optional)* To enable real Email/SMS OTPs, fill in `SMTP_*`, `TEXTBELT_API_KEY`, or `TWILIO_*` in Render's **Environment** tab and set `DEV_OTP_BYPASS=false`.
6. *(Optional)* For persistent SQLite storage across restarts/deploys, upgrade the Render plan to **Starter** and uncomment the `disk:` block in `render.yaml` plus set `DATA_DIR=/var/data`.
