# PUPSJ Room Scheduling System

A full-featured, role-based room scheduling application for the PUP Santa Rosa Campus (formerly PUP-Sta. Rosa–Sto. Tomas). Built with PHP, MySQL, and vanilla CSS/JS — zero framework dependencies.

## Stack

- Apache HTTP Server
- PHP 8.x with PDO MySQL enabled
- MySQL or MariaDB
- No Composer, Node, or external runtime dependencies

Designed to be dropped into an `htdocs` folder and accessed by multiple users on a shared local network.

## Features

- **Role-based access** — Admin (full CRUD, approvals) and Professor (view own schedule, submit reschedule requests)
- **Block-schedule week calendar** — Each booking rendered as a single `<td rowspan="N">` spanning its duration; lane-based overlap handling splits the day into sub-columns when bookings conflict
- **Room color coding** — 12-color palette applied via CSP-compliant `<style>` rules + `data-room` attribute; sticky-note card design on calendar blocks
- **Visual design** — Warm, polished UI with 12px/16px rounded panels, 8px inputs, hover-lift buttons, focus glow rings, entrance animations, and multi-layer gradient backgrounds
- **Responsive & accessible** — Mobile-friendly layout, skip-link, keyboard focus indicators, screen-reader labels
- **Dashboard stats** — Role-aware summary cards with click-through to relevant pages
- **Professor management** — CRUD operations for professor accounts
- **Room & section management** — CRUD for rooms and sections
- **Schedule creation** — Day-of-week picker (Mon–Sun) with server-computed next-occurrence dates; 5-minute time step granularity
- **Schedule filters** — Combined day-of-week, professor, and room filters in a compact inline bar; embedded week-plot preview on the Schedules page
- **Reschedule requests** — Professors submit requests (no classes, emergency, urgency, other); admin approves or rejects with a single click
- **Audit logs** — Filterable activity log with inline compact filters
- **Conflict detection** — Strict overlap checking for professor, room, and section; past-date/time validation prevents scheduling in the past
- **Race-condition protection** — MySQL advisory lock on the selected date during schedule writes
- **Calendar date jump** — Quick-navigate to any week via date input in the calendar header
- **Now-line indicator** — Red line + dot in today's column on the week calendar
- **Password management** — Users change their own password; password visibility toggle on all password fields
- **Security** — CSRF tokens, POST-only logout, password hashing (`password_hash`), login throttling, HTTP security headers, `HttpOnly`/`SameSite=Lax` session cookies, blocked direct access to sensitive directories

## Quick Start

1. Copy the `room-scheduler` folder into your Apache `htdocs` directory.
2. Edit `config/database.php` if your MySQL credentials differ from `root` with an empty password.
3. Open `http://localhost/room-scheduler/install.php` in your browser.
4. Click **Install / Repair Database**. The installer will report any issues encountered.
5. Open `http://localhost/room-scheduler/` to log in.

**Seed accounts:**

| Role      | Email              | Password        |
|-----------|--------------------|-----------------|
| Admin     | admin@example.com  | Admin@12345     |
| Professor | ada@example.com    | Professor@12345 |
| Professor | grace@example.com  | Professor@12345 |

18 professor accounts are seeded in total. **Change these passwords before using beyond a local prototype.**

## Role Access

### Admin

- Create, edit, and deactivate professors, rooms, and sections
- Create, cancel, and reschedule class schedules
- Approve or reject professor reschedule requests
- View full audit logs

### Professor

- View their own class schedule (read-only week view)
- Submit reschedule requests (no classes, emergency, urgency, other)
- Track the status of their requests
- Change their own password

## Security

- Password hashing via PHP `password_hash()`
- CSRF tokens on all state-changing forms
- POST-only logout (no GET-based session destruction)
- Role-based access enforcement on pages and actions
- Server-side validation for submitted IDs, dates, times, and choices
- Login throttling after repeated failed attempts
- HTTP security headers (`X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`)
- `HttpOnly` and `SameSite=Lax` session cookies
- Blocked direct web access to `config/`, `database/`, and `lib/`
- Installer locks after seed users exist; set `INSTALLER_ENABLED=1` temporarily to re-run

## Access

| Location                                    | URL                                         |
|---------------------------------------------|---------------------------------------------|
| Local development                           | `http://localhost/room-scheduler/`          |
| LAN (use server's IP)                       | `http://192.168.x.x/room-scheduler/`        |

Ensure Apache and MySQL/MariaDB are running and your firewall permits LAN access to Apache.

## Database

- Database name: `room_scheduler`
- Schema: `database/schema.sql` (auto-installed on first run)
- Seed data: 18 professors (3 sample + 15 additional), 3 rooms, 3 sections, admin account

### Conflict Rule

A schedule is rejected when a time overlap exists for:

- the **same professor**
- the **same room**
- the **same section**

Overlap predicate:

```sql
existing.start_time < requested_end_time
AND existing.end_time > requested_start_time
```

All schedule writes use a MySQL/MariaDB advisory lock on the target date to prevent race-condition double bookings.
