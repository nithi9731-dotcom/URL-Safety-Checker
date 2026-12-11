# URLShield — URL Safety Checker & Phishing Analyzer

A full-stack MERN cybersecurity web application that performs **static, rule-based heuristic analysis** of URLs to detect phishing indicators, suspicious domains, URL shorteners, IP-based hosts, excessive subdomains, and structural obfuscation—without ever visiting, fetching, or executing untrusted URLs.

> **Important Security & Provenance Notice**
> - **Static Inspection Only:** Target URLs are parsed and evaluated strictly as strings using Node's `URL` parser and deterministic rules. The server never sends HTTP requests to, resolves, or opens user-submitted URLs.
> - **Heuristic vs. Verified Threat Intelligence:** All risk scores (`0–100`) and classifications (`Safe`, `Suspicious`, `Dangerous`) are **rule-based heuristic assessments**. Every scan report explicitly states that live external threat-intelligence feeds were **Not Checked (Local Heuristic Mode)**.

---

## Project Folder Structure

```text
URL SAFETY CHECKER/
├── README.md
├── backend/
│   ├── package.json
│   ├── .env.example
│   ├── .env
│   ├── src/
│   │   ├── app.js                     # Express app factory, Helmet, CORS, routes
│   │   ├── server.js                  # MongoDB connection + HTTP server entry
│   │   ├── config/
│   │   │   └── db.js                  # Mongoose connection helper
│   │   ├── middleware/
│   │   │   ├── auth.js                # JWT protect, optionalAuth, requireAdmin
│   │   │   └── errorHandler.js        # 404 and centralized error handlers
│   │   ├── models/
│   │   │   ├── User.js                # User schema + bcryptjs password hashing
│   │   │   └── Scan.js                # Scan history & heuristic report schema
│   │   ├── controllers/
│   │   │   ├── authController.js      # Register, login, profile
│   │   │   ├── scanController.js      # URL scan, user history, stats, delete
│   │   │   └── adminController.js     # Admin overview, user & scan monitoring
│   │   ├── routes/
│   │   │   ├── authRoutes.js
│   │   │   ├── scanRoutes.js
│   │   │   └── adminRoutes.js
│   │   ├── services/
│   │   │   └── urlAnalyzer.js         # Static URL validation & heuristic engine
│   │   ├── utils/
│   │   │   └── scanQuery.js           # Shared pagination & filter builder
│   │   └── scripts/
│   │       └── seed.js                # Optional local dev seed (admin, user, scans)
│   └── tests/
│       ├── urlAnalyzer.test.js        # Unit tests for heuristic rules
│       └── api.test.js                # API integration tests (in-memory MongoDB)
└── frontend/
    ├── package.json
    ├── index.html
    ├── vite.config.js                 # Vite dev server + /api proxy to backend
    ├── .env.example
    └── src/
        ├── main.jsx
        ├── App.jsx                    # Router & application shell
        ├── index.css                  # Responsive dark SOC cybersecurity theme
        ├── api/
        │   └── client.js              # Axios instance + JWT interceptor
        ├── context/
        │   └── AuthContext.jsx        # Auth state & token persistence
        ├── components/
        │   ├── Navbar.jsx             # Responsive navigation bar
        │   ├── ProtectedRoute.jsx     # Auth & admin route guard
        │   ├── RiskGauge.jsx          # 0–100 animated SVG risk score gauge
        │   ├── ScanReport.jsx         # Detailed findings, anatomy & provenance
        │   └── StatCard.jsx           # Telemetry KPI card
        └── pages/
            ├── ScannerPage.jsx        # Public/authenticated URL scanner
            ├── LoginPage.jsx          # Sign-in form
            ├── RegisterPage.jsx       # Account registration form
            ├── DashboardPage.jsx      # User statistics & scan history
            └── AdminDashboardPage.jsx # Admin user & scan monitoring console
```

---

## Implemented Features

1. **URL Input & Validation** — Rejects empty inputs, whitespace/control chars, malformed hostnames, and dangerous schemes (`javascript:`, `data:`, `vbscript:`, `file:`, `ftp:`).
2. **HTTPS Protocol & Port Detection** — Flags unencrypted `http://` links and non-standard network ports.
3. **Suspicious Keyword Detection** — Detects credential/account lures (`login`, `verify`, `password`, `wallet`, etc.), urgency keywords, and brand impersonation.
4. **IP Address-Based URL Detection** — Flags raw IPv4, IPv6, and obfuscated integer/hex IP hosts.
5. **URL Shortener Detection** — Identifies common link shorteners (`bit.ly`, `tinyurl.com`, `t.co`, `rebrand.ly`, etc.) without following redirects.
6. **Suspicious Domain Detection** — Detects high-abuse TLDs, `xn--` Punycode homographs, `@` authority tricks, excessive hyphens, leetspeak typosquatting, and executable/double file extensions.
7. **Unusual URL Length Detection** — Scores elevated (`>75`), high (`>100`), and severe (`>150`) URL lengths, oversized query strings, and heavy percent-encoding.
8. **Multiple Subdomain Detection** — Parses public suffixes and flags deep subdomain layering (e.g., `login.paypal.com.verify.xyz`).
9. **Compound Rule-Based Phishing Correlation** — Escalates combined patterns (e.g., HTTP + login keyword, IP host + verify keyword, brand mismatch + suspicious TLD).
10. **Risk Score Calculation (`0–100`)** — Transparent weighted scoring with per-rule point breakdown.
11. **Classification** — Maps scores into `Safe` (`0–29`), `Suspicious` (`30–64`), and `Dangerous` (`65–100`).
12. **Detailed Scan Report** — Displays URL anatomy, triggered findings with evidence, passed checks, recommendations, and heuristic vs. threat-intel provenance.
13. **User Registration & Login** — Full auth flow with validation and role-based access control.
14. **JWT Authentication & bcrypt Hashing** — `jsonwebtoken` + `bcryptjs` password hashing.
15. **User Dashboard** — Total scans, Safe/Suspicious/Dangerous counts, average risk score, breakdown bar, and filterable history.
16. **MongoDB Scan History** — Persistent scan documents stored with Mongoose.
17. **Admin Dashboard** — Platform overview metrics, top triggered heuristic rules, user role/status management, and global scan audit log.
18. **Responsive Cybersecurity UI** — Mobile-friendly dark Security Operations Center theme.

---

## Prerequisites

- **Node.js** (v18+ recommended; verified on v26.13.1)
- **npm**
- **MongoDB** (local MongoDB Community Server on `mongodb://127.0.0.1:27017` or a MongoDB Atlas connection string)

---

## Installation & Setup

### 1. Configure Backend Environment

```bash
cd backend
cp .env.example .env
```

Edit `backend/.env` if needed:

```env
PORT=5000
MONGODB_URI=mongodb://127.0.0.1:27017/url_safety_checker
JWT_SECRET=replace_with_a_strong_random_secret_at_least_32_chars
JWT_EXPIRES_IN=7d
CLIENT_ORIGIN=http://localhost:5173
```

### 2. Install Backend Dependencies

```bash
cd backend
npm install
```

### 3. (Optional) Seed Local Development Users & Sample Scans

Make sure MongoDB is running first, then run:

```bash
cd backend
npm run seed
```

Seeded local accounts:
- **Admin:** `admin@urlshield.local` / `Admin@12345`
- **User:** `analyst@urlshield.local` / `Analyst@12345`

### 4. Install Frontend Dependencies

```bash
cd frontend
npm install
```

---

## Running Locally

Open two terminals:

**Terminal 1 — Backend API (`http://localhost:5000`):**
```bash
cd backend
npm run dev
```

**Terminal 2 — Frontend React App (`http://localhost:5173`):**
```bash
cd frontend
npm run dev
```

Then open `http://localhost:5173` in your browser.

---

## Running Tests

Backend unit and API integration tests (uses `mongodb-memory-server` so no external MongoDB instance is needed to run tests):

```bash
cd backend
npm test
```

Frontend production build check:

```bash
cd frontend
npm run build
```

---

## Deploying to Render + MongoDB Atlas

The repository includes a [`render.yaml`](render.yaml) Render Blueprint that provisions:
1. **`urlshield-api`** — Node.js Web Service (`backend/`) with health check at `/api/health` and auto-generated `JWT_SECRET`.
2. **`urlshield-web`** — Static Site (`frontend/`) built with Vite, SPA rewrite rules (`/* -> /index.html`), and `VITE_API_URL` wired to `urlshield-api`.

### Quick Deployment Steps
1. **MongoDB Atlas:** Create a free M0 cluster, add a database user, allow Network Access (`0.0.0.0/0` for Render's dynamic outbound IPs), and copy the connection string (include a database name such as `/url_safety_checker`).
2. **Push to GitHub:** Initialize git in this folder, commit the project (`.gitignore` excludes `node_modules` and `.env`), and push to a GitHub repository.
3. **Deploy via Render Blueprint:** In Render, click **New + -> Blueprint**, connect your repository, and paste your `MONGODB_URI` when prompted.
4. **Lock Down CORS:** Once `urlshield-web` is live, copy its `https://...onrender.com` URL and set `CLIENT_ORIGIN` on `urlshield-api` to that exact URL.
