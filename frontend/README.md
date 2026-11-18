# LIFF frontend

The LIFF client is a small, framework-free HTML/CSS/JavaScript interface.

- `liff/index.html` contains the page structure.
- `liff/css/` contains the page stylesheets.
- `liff/js/app.js` initializes the dashboard and imports the LIFF, sidebar, and dashboard modules.
- `liff/js/` contains the JavaScript modules.
- `liff/json/` contains the sidebar configuration and dashboard demo data.

The existing FastAPI app serves these files under `/liff/` and exposes the public LIFF configuration at `/liff/config`.