# PUPSJ Room Scheduling System — Project Context

## Stack
- Apache + PHP 8.x + MySQL/MariaDB
- No Composer, Node, or external dependencies
- Vanilla CSS/JS, CSP-compliant (no inline styles, `style-src 'self'`)
- Cache-busting via `?v=filemtime()` on CSS/JS includes

## Auth & Roles
- Admin: `admin@example.com` / `Admin@12345`
- Professor: `ada@example.com` / `Professor@12345` (18 seeded accounts)
- Session-based auth with `HttpOnly` + `SameSite=Lax` cookies
- CSRF tokens on all state-changing forms
- Role checks on pages (`$_SESSION['role']`) and actions

## Key Architecture
- Single-entry `index.php` with `?page=` routing; `render_{page}()` functions
- `lib/ScheduleService.php` — scheduling logic, conflict detection, `assertFutureTime()`
- `config/database.php` — PDO connection (root/empty password, db `room_scheduler`)
- `assets/app.css` — all styles (~1200 lines)
- `assets/app.js` — password toggle, logout modal, confirm dialogs, `snapTime()`

## Calendar System
- Table-based block schedule: each booking = 1 `<td rowspan="N">` spanning its duration
- Lane algorithm handles overlaps via sub-columns in the same day
- Time range: 7:00 AM – 9:00 PM (29 rows)
- Room colors via `<style>` + `data-room` attribute (CSP-safe)
- Now-line indicator in today's column
- URL: `?page=calendar&date=YYYY-MM-DD` (snaps to Monday of week)

## Schedules
- Day-of-week picker (Mon–Sun), server computes next occurrence date
- 5-min time granularity (`step="300"`, JS `snapTime()`)
- Past-date/time validation: `ScheduleService::assertFutureTime()`
- Filters: day-of-week + professor + room in `.page-head` inline bar
- Embedded week-plot preview on Schedules page

## Design Tokens
- `--bg: #f8f4f2` (warm base)
- `--primary: #7a1118` (maroon)
- `--accent: #cf9b21` (gold)
- `--surface: #ffffff`
- `--line: #eadbd8` (warm border)
- `--shadow: 0 16px 40px rgba(74,13,18,0.1)`
- Panels: 12px radius, `.panel` 24px padding
- Inputs: 44px min-height, 8px radius, focus glow `rgba(122,17,24,0.10)`
- Buttons: 8px radius, primary hover lifts -1px with glow shadow

## Validation & Security
- `assertFutureTime($date, $start_time)` — rejects past dates & same-day past times
- MySQL advisory lock (`GET_LOCK`/`RELEASE_LOCK`) on schedule writes per date
- Conflict detection: `start_time < requested_end AND end_time > requested_start`
- Password hashing, login throttling, POST-only logout
- Blocked direct access to `config/`, `database/`, `lib/`
