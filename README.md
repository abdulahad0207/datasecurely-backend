# datasecurely — Scanner Backend

Real, passive security checks for the AI Website Scanner: SSL/TLS, HTTPS
enforcement, security headers, cookie flags, exposed sensitive files,
technology disclosure, mixed content, and email spoofing risk (SPF/DMARC/MX).

No port scanning, no auth bypass — every check is a plain HTTP(S) or DNS
request, the same kind a browser already makes to a public site.

## Deploy to Render (free tier)

1. Push this `datasecurely-backend` folder to a new GitHub repo (or a
   `backend/` folder inside your existing site repo).
2. Go to https://render.com → sign up (free) → **New +** → **Web Service**.
3. Connect your GitHub repo, select this folder as the root if needed.
4. Settings:
   - **Runtime:** Python 3
   - **Build Command:** `pip install -r requirements.txt`
   - **Start Command:** `uvicorn app:app --host 0.0.0.0 --port $PORT`
   - **Instance Type:** Free
5. Click **Create Web Service**. First deploy takes a few minutes.
6. Once live, Render gives you a URL like:
   `https://datasecurely-scanner.onrender.com`
7. Test it: open `https://your-url.onrender.com/health` in a browser —
   should show `{"status":"ok"}`.

## Connect the frontend

Open `assets/scanner.js` in the website folder and replace the placeholder:

```js
const SCANNER_API_URL = "https://REPLACE-WITH-YOUR-BACKEND-URL.onrender.com";
```

with your real Render URL (no trailing slash). Redeploy the site to Netlify
after saving.

## Also update CORS in app.py

In `app.py`, the `allow_origins` list currently includes `"*"` as a fallback.
Once your custom domain is live, remove `"*"` and keep only your real
domain(s) so random sites can't hit your API from a browser:

```python
allow_origins=[
    "https://datasecurely.netlify.app",
    "https://datasecurely.com",   # your real domain, once live
],
```

## Free tier note

Render's free tier "spins down" after 15 minutes of no traffic — the first
scan after a quiet period can take 20–50 seconds to wake up. This is normal
and not a bug. Paid tier ($7/mo) removes the cold start if it matters later.

## Local testing

```bash
pip install -r requirements.txt
uvicorn app:app --reload --port 8000
# then POST to http://localhost:8000/scan  {"url": "example.com"}
```
