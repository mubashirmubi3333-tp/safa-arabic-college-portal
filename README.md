# Safa Arabic College Portal

Student, Teachers & Admin web portal for **Safa Arabic College, Pookkattiri** (Affiliated to University of Calicut).

## Folder Structure

```text
safa-arabic-college-portal/
├── wrangler.jsonc          # Cloudflare Workers Static Assets config (serves ./public)
├── database.rules.json     # Firebase Realtime Database security rules
├── README.md               # This guide
└── public/
    ├── index.html          # Single clean portal page (Student / Teacher / Admin)
    ├── student.html        # Redirect shim -> ./?role=student
    ├── teacher.html        # Redirect shim -> ./?role=teacher
    ├── admin.html          # Redirect shim -> ./?role=admin
    ├── manifest.json       # PWA manifest (Install App)
    ├── sw.js               # Service Worker (offline app shell + notification clicks)
    └── assets/
        ├── logo.jpg        # College emblem
        ├── style.css       # Clean responsive forest-green / sage / sand theme
        └── app.js          # All portal logic (ES module, Firebase RTDB + Auth)
```

## Entry Links

- Student Portal: `/` (or `/student` or `/student.html`)
- Teachers Portal: `/teacher` (or `/?role=teacher` or `/teacher.html`)
- Admin Portal: `/admin` (or `/?role=admin` or `/admin.html`)

## What Was Fixed & Added

1. **Admin Panel restored** — Visible inside the sidebar for Admins, plus Admin now gets full Attendance tools.
2. **No more 4× duplicate HTML files** — One `public/index.html` + shared `style.css` + `app.js` + extracted `logo.jpg`.
3. **Malayalam / Unicode-safe keys** — Fixed `keySafe()` collision bug for Malayalam names; added optional **Admission / Register No**.
4. **Security improvements**:
   - Salted SHA-256 PIN hashing (backward-compatible with existing unsalted hashes; auto-upgrades on login).
   - **College Staff Invite Code** enforced for new teacher/class-teacher/principal signups.
   - Admin can **Block / Allow / Delete** staff accounts.
   - Role-scoped Firebase listeners so students do not download the full student directory or login logs.
   - `escapeHtml()` & `safeUrl()` applied consistently (fixed `admDaySummary` XSS).
5. **Attendance upgrades**:
   - Fixed **Leave (`L`)** message bug & separate Leave count.
   - Shows exact number of consecutive classes needed to reach 75%.
   - **Bulk Daily Roll-Call** (mark entire F1/F2/F3 batch on one screen + "Mark All Present").
   - **Monthly CSV Export**.
   - **Student Leave Request** workflow (approved leaves auto-mark `L` on the calendar).
6. **College App features**:
   - **Structured Timetable Grid** (F1/F2/F3, Mon–Sat, 6 periods) + notes.
   - **Syllabus & Study Materials** (PDF / Google Drive links with batch filter).
   - **Per-Student Fee Status** (Paid / Partial / Pending) + general fee structure.
   - **Internal & Assignment Marks** card inside Results tab.
   - **Teams Live Leaderboard** (`Team Ar-Raad` vs `Team Al-Barq`), **Program Winners** (`1st/2nd/3rd`), student **Self-Registration**, and strict **`maxParticipants`** enforcement.
   - **PWA** (`manifest.json` + `sw.js`), **Install App** prompt, once-per-session splash with **Skip** button, full **English / മലയാളം** toggle, and toast notifications.
7. **Editor safety** — Timetable, Syllabus, Fees, and Timetable Grid now guard against remote snapshot overwrites while typing.

## First-Time Setup Checklist (Important!)

1. **Upload to GitHub**: Push all files inside this folder (including `public/`, `wrangler.jsonc`, `database.rules.json`, `README.md`) to your repository root.
2. **Deploy with Cloudflare**: Cloudflare Workers/Pages reads `wrangler.jsonc` and serves `./public` automatically.
3. **Import Firebase Rules**:
   - Go to **Firebase Console → Realtime Database → Rules**.
   - Paste the contents of `database.rules.json` and click **Publish**.
4. **Set the Staff Invite Code** (required for new teacher signups!):
   - Log in at `/admin` using your Firebase Admin email & password.
   - Go to **Admin Panel → Staff & Logo**.
   - Set a **College Staff Invite Code** (at least 4 characters) and click **Save Staff Code**.
   - Share that code privately with Safa Arabic College teachers only.

## Important Security Note

Right now, **Admin** uses real Firebase Authentication, while **Students & Teachers** use PIN/code verification in Firebase Realtime Database so existing student logins keep working without forcing everyone to create email accounts immediately. For maximum long-term security, consider migrating students and teachers to Firebase Authentication (email/password or phone OTP) and restricting all `.write` rules to `auth != null`.
