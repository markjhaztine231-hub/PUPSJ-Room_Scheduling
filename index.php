<?php

require_once __DIR__ . '/lib/bootstrap.php';

$page = $_GET['page'] ?? 'dashboard';
try {
    $user = Auth::user();
} catch (PDOException $e) {
    render_database_unavailable($e);
    exit;
}

if ($page === 'logout') {
    flash('error', 'Please use the logout button.');
    redirect('index.php');
}

if (($_SERVER['REQUEST_METHOD'] ?? 'GET') === 'POST') {
    try {
        if (($_POST['action'] ?? '') === 'login') {
            verify_csrf();
            if (($_SESSION['login_block_until'] ?? 0) > time()) {
                throw new RuntimeException('Too many login attempts. Please wait a few minutes and try again.');
            }

            if (Auth::attempt($_POST['email'] ?? '', $_POST['password'] ?? '')) {
                unset($_SESSION['login_attempts'], $_SESSION['login_block_until']);
                AuditLog::record('login', 'Signed in');
                redirect('index.php');
            }

            $_SESSION['login_attempts'] = (int) ($_SESSION['login_attempts'] ?? 0) + 1;
            if ($_SESSION['login_attempts'] >= 5) {
                $_SESSION['login_block_until'] = time() + 300;
            }

            flash('error', 'Invalid email or password.');
            redirect('index.php?page=login');
        }

        if (($_POST['action'] ?? '') === 'forgot_password') {
            verify_csrf();
            unset($_SESSION['password_reset_link']);
            $email = require_email('email', 'Email');
            $userForReset = fetch_one('SELECT id, name FROM users WHERE email = ? AND status = "active" LIMIT 1', [$email]);

            if ($userForReset) {
                $_SESSION['password_reset_link'] = create_password_reset_link((int) $userForReset['id']);
                AuditLog::record('password_reset_request', 'Requested password reset', 'user', $userForReset['id']);
            }

            flash('success', 'If an active account matches that email, a reset link is ready below.');
            redirect('index.php?page=forgot_password');
        }

        if (($_POST['action'] ?? '') === 'reset_password') {
            verify_csrf();
            $token = trim((string) ($_POST['token'] ?? ''));
            $newPassword = require_password('new_password', 'New password');
            $confirmPassword = (string) ($_POST['confirm_password'] ?? '');

            if ($newPassword !== $confirmPassword) {
                throw new RuntimeException('New password and confirmation do not match.');
            }

            $resetUser = consume_password_reset_token($token, $newPassword);
            AuditLog::record('password_reset_complete', 'Completed password reset', 'user', $resetUser['id']);
            flash('success', 'Password reset complete. You can now sign in.');
            redirect('index.php?page=login');
        }

        Auth::requireLogin();
        verify_csrf();
        $action = $_POST['action'] ?? '';
        Auth::authorizeAction($action);
        $user = Auth::user();

        if ($action === 'logout') {
            AuditLog::record('logout', 'Signed out');
            Auth::logout();
            redirect('index.php?page=login');
        }

        if ($action === 'update_profile') {
            $stmt = Database::pdo()->prepare('
                UPDATE users
                SET name = ?, email = ?, department = ?
                WHERE id = ?
            ');
            $stmt->execute([
                require_text('name', 'Name', 120),
                require_email('email', 'Email'),
                optional_text('department', 120),
                $user['id'],
            ]);
            AuditLog::record('profile_update', 'Updated own profile', 'user', $user['id']);
            flash('success', 'Profile updated.');
            redirect('index.php?page=profile');
        }

        if ($action === 'change_password') {
            $currentPassword = (string) ($_POST['current_password'] ?? '');
            $newPassword = require_password('new_password', 'New password');
            $confirmPassword = (string) ($_POST['confirm_password'] ?? '');

            if (!password_verify($currentPassword, $user['password_hash'])) {
                throw new RuntimeException('Current password is incorrect.');
            }
            if ($newPassword !== $confirmPassword) {
                throw new RuntimeException('New password and confirmation do not match.');
            }

            $stmt = Database::pdo()->prepare('UPDATE users SET password_hash = ? WHERE id = ?');
            $stmt->execute([password_hash($newPassword, PASSWORD_DEFAULT), $user['id']]);
            AuditLog::record('password_change', 'Changed own password', 'user', $user['id']);
            flash('success', 'Password changed.');
            redirect('index.php?page=profile');
        }

        if ($action === 'create_professor') {
            Auth::requireAdmin();
            $password = require_password('password', 'Temporary password', 'Professor@12345');
            $stmt = Database::pdo()->prepare('
                INSERT INTO users (name, email, password_hash, role, department)
                VALUES (?, ?, ?, "professor", ?)
            ');
            $name = require_text('name', 'Name', 120);
            $email = require_email('email', 'Email');
            $stmt->execute([
                $name,
                $email,
                password_hash($password, PASSWORD_DEFAULT),
                optional_text('department', 120),
            ]);
            AuditLog::record('professor_create', 'Created professor ' . $name, 'user', Database::pdo()->lastInsertId());
            flash('success', 'Professor added.');
            redirect('index.php?page=professors');
        }

        if ($action === 'create_room') {
            Auth::requireAdmin();
            $stmt = Database::pdo()->prepare('INSERT INTO rooms (code, name, building, capacity) VALUES (?, ?, ?, ?)');
            $roomCode = strtoupper(require_text('code', 'Room code', 40));
            $stmt->execute([
                $roomCode,
                require_text('name', 'Room name', 120),
                optional_text('building', 120),
                optional_positive_int('capacity', 'Capacity'),
            ]);
            AuditLog::record('room_create', 'Created room ' . $roomCode, 'room', Database::pdo()->lastInsertId());
            flash('success', 'Room added.');
            redirect('index.php?page=rooms');
        }

        if ($action === 'create_section') {
            Auth::requireAdmin();
            $stmt = Database::pdo()->prepare('INSERT INTO sections (code, name, year_level) VALUES (?, ?, ?)');
            $sectionCode = strtoupper(require_text('code', 'Section code', 40));
            $stmt->execute([
                $sectionCode,
                require_text('name', 'Section name', 120),
                optional_text('year_level', 40),
            ]);
            AuditLog::record('section_create', 'Created section ' . $sectionCode, 'section', Database::pdo()->lastInsertId());
            flash('success', 'Section added.');
            redirect('index.php?page=sections');
        }

        if ($action === 'update_section') {
            Auth::requireAdmin();
            $sectionId = require_positive_int('section_id', 'Section');
            $stmt = Database::pdo()->prepare('UPDATE sections SET code = ?, name = ?, year_level = ? WHERE id = ?');
            $sectionCode = strtoupper(require_text('code', 'Section code', 40));
            $stmt->execute([
                $sectionCode,
                require_text('name', 'Section name', 120),
                optional_text('year_level', 40),
                $sectionId,
            ]);
            AuditLog::record('section_update', 'Updated section ' . $sectionCode, 'section', $sectionId);
            flash('success', 'Section updated.');
            redirect('index.php?page=sections');
        }

        if ($action === 'create_schedule') {
            Auth::requireAdmin();
            $dayNames = ['Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday', 'Sunday'];
            $dayName = require_choice('day_of_week', 'Day', $dayNames);
            $dayNums = array_combine($dayNames, [1,2,3,4,5,6,0]);
            $targetDow = $dayNums[$dayName];
            $today = new DateTime('today');
            $diff = $targetDow - (int) $today->format('w');
            if ($diff <= 0) $diff += 7;
            $scheduleDate = (clone $today)->modify("+$diff days")->format('Y-m-d');
            ScheduleService::create([
                'professor_id' => require_positive_int('professor_id', 'Professor'),
                'room_id' => require_positive_int('room_id', 'Room'),
                'section_id' => require_positive_int('section_id', 'Section'),
                'schedule_date' => $scheduleDate,
                'start_time' => require_time_value('start_time', 'Start time'),
                'end_time' => require_time_value('end_time', 'End time'),
            ], $user['id']);
            AuditLog::record('schedule_create', 'Created class schedule');
            flash('success', 'Schedule created for ' . $dayName . ' (' . e($scheduleDate) . ').');
            redirect('index.php?page=schedules');
        }

        if ($action === 'cancel_schedule') {
            Auth::requireAdmin();
            $scheduleId = require_positive_int('schedule_id', 'Schedule');
            ScheduleService::cancel($scheduleId);
            AuditLog::record('schedule_cancel', 'Cancelled schedule #' . $scheduleId, 'schedule', $scheduleId);
            flash('success', 'Schedule cancelled.');
            redirect('index.php?page=schedules');
        }

        if ($action === 'reschedule_schedule') {
            Auth::requireAdmin();
            $scheduleId = require_positive_int('schedule_id', 'Schedule');
            ScheduleService::reschedule(
                $scheduleId,
                require_date_value('requested_date', 'Requested date'),
                require_time_value('requested_start_time', 'Requested start time'),
                require_time_value('requested_end_time', 'Requested end time')
            );
            AuditLog::record('schedule_reschedule', 'Rescheduled schedule #' . $scheduleId, 'schedule', $scheduleId);
            flash('success', 'Schedule rescheduled.');
            redirect('index.php?page=schedules');
        }

        if ($action === 'request_reschedule') {
            $scheduleId = require_positive_int('schedule_id', 'Schedule');
            ScheduleService::createRequest(
                $scheduleId,
                (int) $user['id'],
                require_date_value('requested_date', 'Requested date'),
                require_time_value('requested_start_time', 'Requested start time'),
                require_time_value('requested_end_time', 'Requested end time'),
                require_choice('reason_type', 'Reason type', ['no_classes', 'emergency', 'urgency', 'other'])
            );
            AuditLog::record('reschedule_request', 'Submitted reschedule request for schedule #' . $scheduleId, 'schedule', $scheduleId);
            flash('success', 'Reschedule request sent.');
            redirect('index.php?page=my_schedule');
        }

        if ($action === 'approve_request') {
            Auth::requireAdmin();
            $requestId = require_positive_int('request_id', 'Request');
            ScheduleService::approveRequest($requestId, (int) $user['id'], optional_text('admin_note', 255));
            AuditLog::record('request_approve', 'Approved reschedule request #' . $requestId, 'request', $requestId);
            flash('success', 'Request approved and schedule updated.');
            redirect('index.php?page=requests');
        }

        if ($action === 'reject_request') {
            Auth::requireAdmin();
            $requestId = require_positive_int('request_id', 'Request');
            ScheduleService::rejectRequest($requestId, (int) $user['id'], optional_text('admin_note', 255));
            AuditLog::record('request_reject', 'Rejected reschedule request #' . $requestId, 'request', $requestId);
            flash('success', 'Request rejected.');
            redirect('index.php?page=requests');
        }
    } catch (Throwable $e) {
        flash('error', $e->getMessage());
        redirect_back('index.php');
    }
}

if ($page === 'login') {
    render_login();
    exit;
}

if ($page === 'forgot_password') {
    render_forgot_password();
    exit;
}

if ($page === 'reset_password') {
    render_reset_password();
    exit;
}

Auth::requireLogin();
Auth::authorizePage($page);
$user = Auth::user();

render_header($page, $user);

if ($page === 'schedules') {
    Auth::requireAdmin();
    render_schedules();
} elseif ($page === 'rooms') {
    Auth::requireAdmin();
    render_rooms();
} elseif ($page === 'sections') {
    Auth::requireAdmin();
    render_sections();
} elseif ($page === 'professors') {
    Auth::requireAdmin();
    render_professors();
} elseif ($page === 'requests') {
    Auth::requireAdmin();
    render_requests();
} elseif ($page === 'profile') {
    render_profile($user);
} elseif ($page === 'room_overview') {
    render_room_overview($user);
} elseif ($page === 'calendar') {
    render_calendar($user);
} elseif ($page === 'audit_logs') {
    Auth::requireAdmin();
    render_audit_logs();
} elseif ($page === 'my_schedule') {
    render_my_schedule($user);
} else {
    render_dashboard($user);
}

render_footer();

function render_login()
{
    ?>
    <!doctype html>
    <html lang="en">
    <head>
        <meta charset="utf-8">
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <title>PUPSJ Room Scheduling System</title>
        <link rel="stylesheet" href="assets/app.css?v=<?= filemtime('assets/app.css') ?>">
        <script src="assets/app.js?v=<?= filemtime('assets/app.js') ?>" defer></script>
    </head>
    <body class="login-body">
        <main class="login-panel">
            <div class="login-brand">
                <div class="logo-mark"><img src="assets/pupsj-logo.png" alt="PUPSJ logo"></div>
                <div>
                    <h1>PUPSJ Room Scheduling System</h1>
                    <p>Room scheduling made simple</p>
                </div>
            </div>
            <?php foreach (flashes() as $message): ?>
                <div class="alert <?= e($message['type']) ?>" role="alert"><?= e($message['message']) ?></div>
            <?php endforeach; ?>
            <form method="post">
                <?= csrf_field() ?>
                <input type="hidden" name="action" value="login">
                <label>Email 
                    <input type="email" name="email" autocomplete="username" required autofocus>
                </label>
                <label>Password
                    <span class="password-field">
                        <input type="password" name="password" autocomplete="current-password" required>
                        <button type="button" data-toggle-password aria-label="Show password">
                            <span aria-hidden="true">&#128065;</span>
                        </button>
                    </span>
                </label>
                <button class="button primary full" type="submit">Sign in</button>
                <p class="auth-links"><a href="index.php?page=forgot_password">Forgot password?</a></p>
            </form>
        </main>
    </body>
    </html>
    <?php
}

function render_database_unavailable($error)
{
    $message = $error instanceof Throwable ? $error->getMessage() : 'Database connection failed.';
    ?>
    <!doctype html>
    <html lang="en">
    <head>
        <meta charset="utf-8">
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <title>Database Unavailable - PUPSJ Room Scheduling System</title>
        <link rel="stylesheet" href="assets/app.css?v=<?= filemtime('assets/app.css') ?>">
    </head>
    <body class="login-body">
        <main class="login-panel">
            <div class="login-brand">
                <div class="logo-mark"><img src="assets/pupsj-logo.png" alt="PUPSJ logo"></div>
                <div>
                    <h1>Database Unavailable</h1>
                    <p>PUPSJ Room Scheduling System</p>
                </div>
            </div>
            <div class="alert error" role="alert">
                MySQL is not accepting connections right now.
            </div>
            <div class="reset-link-box">
                <strong>Check XAMPP</strong>
                <span>Start MySQL in the XAMPP Control Panel, then refresh this page.</span>
                <span>If MySQL is running on a different port, update <code>config/database.php</code>.</span>
            </div>
            <p class="muted">Connection detail: <?= e($message) ?></p>
        </main>
    </body>
    </html>
    <?php
}

function render_forgot_password()
{
    $resetLink = $_SESSION['password_reset_link'] ?? '';
    unset($_SESSION['password_reset_link']);
    ?>
    <!doctype html>
    <html lang="en">
    <head>
        <meta charset="utf-8">
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <title>Forgot Password - PUPSJ Room Scheduling System</title>
        <link rel="stylesheet" href="assets/app.css?v=<?= filemtime('assets/app.css') ?>">
    </head>
    <body class="login-body">
        <main class="login-panel">
            <div class="login-brand">
                <div class="logo-mark"><img src="assets/pupsj-logo.png" alt="PUPSJ logo"></div>
                <div>
                    <h1>Forgot Password</h1>
                    <p>PUPSJ Room Scheduling System</p>
                </div>
            </div>
            <?php foreach (flashes() as $message): ?>
                <div class="alert <?= e($message['type']) ?>" role="alert"><?= e($message['message']) ?></div>
            <?php endforeach; ?>
            <?php if ($resetLink): ?>
                <div class="reset-link-box">
                    <strong>Local reset link</strong>
                    <a href="<?= e($resetLink) ?>"><?= e($resetLink) ?></a>
                </div>
            <?php endif; ?>
            <form method="post">
                <?= csrf_field() ?>
                <input type="hidden" name="action" value="forgot_password">
                <label>Email
                    <input type="email" name="email" autocomplete="email" required autofocus>
                </label>
                <button class="button primary full" type="submit">Create Reset Link</button>
                <p class="auth-links"><a href="index.php?page=login">Back to login</a></p>
            </form>
        </main>
    </body>
    </html>
    <?php
}

function render_reset_password()
{
    $token = trim((string) ($_GET['token'] ?? ''));
    if (!is_valid_password_reset_token($token)) {
        flash('error', 'That reset link is invalid or expired. Please request a new one.');
        redirect('index.php?page=forgot_password');
    }
    ?>
    <!doctype html>
    <html lang="en">
    <head>
        <meta charset="utf-8">
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <title>Reset Password - PUPSJ Room Scheduling System</title>
        <link rel="stylesheet" href="assets/app.css?v=<?= filemtime('assets/app.css') ?>">
        <script src="assets/app.js?v=<?= filemtime('assets/app.js') ?>" defer></script>
    </head>
    <body class="login-body">
        <main class="login-panel">
            <div class="login-brand">
                <div class="logo-mark"><img src="assets/pupsj-logo.png" alt="PUPSJ logo"></div>
                <div>
                    <h1>Reset Password</h1>
                    <p>Create a new password for your account.</p>
                </div>
            </div>
            <?php foreach (flashes() as $message): ?>
                <div class="alert <?= e($message['type']) ?>" role="alert"><?= e($message['message']) ?></div>
            <?php endforeach; ?>
            <form method="post">
                <?= csrf_field() ?>
                <input type="hidden" name="action" value="reset_password">
                <input type="hidden" name="token" value="<?= e($token) ?>">
                <label>New Password
                    <span class="password-field">
                        <input type="password" name="new_password" autocomplete="new-password" minlength="8" required autofocus>
                        <button type="button" data-toggle-password aria-label="Show password"><span aria-hidden="true">&#128065;</span></button>
                    </span>
                </label>
                <label>Confirm New Password
                    <span class="password-field">
                        <input type="password" name="confirm_password" autocomplete="new-password" minlength="8" required>
                        <button type="button" data-toggle-password aria-label="Show password"><span aria-hidden="true">&#128065;</span></button>
                    </span>
                </label>
                <button class="button primary full" type="submit">Reset Password</button>
            </form>
        </main>
    </body>
    </html>
    <?php
}

function render_header($page, $user)
{
    $titles = [
        'dashboard' => 'Dashboard',
        'schedules' => 'Schedules',
        'rooms' => 'Rooms',
        'sections' => 'Sections',
        'professors' => 'Professors',
        'requests' => 'Reschedule Requests',
        'profile' => 'Profile',
        'room_overview' => 'Room Overview',
        'calendar' => 'Calendar',
        'audit_logs' => 'Audit Logs',
        'my_schedule' => 'My Schedule',
    ];
    $pageTitle = ($titles[$page] ?? 'Dashboard') . ' — PUPSJ Room Scheduling System';
    ?>
    <!doctype html>
    <html lang="en">
    <head>
        <meta charset="utf-8">
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <title><?= e($pageTitle) ?></title>
        <link rel="stylesheet" href="assets/app.css?v=<?= filemtime('assets/app.css') ?>">
        <script src="assets/app.js?v=<?= filemtime('assets/app.js') ?>" defer></script>
    </head>
    <body>
        <a class="skip-link" href="#main-content">Skip to content</a>
        <header class="topbar">
            <div class="brand-lockup">
                <div class="logo-mark small"><img src="assets/pupsj-logo.png" alt="PUPSJ logo"></div>
                <div>
                    <strong>PUPSJ Room Scheduling System</strong>
                    <span><?= e($user['name']) ?> - <?= e(ucfirst($user['role'])) ?></span>
                </div>
            </div>
            <nav aria-label="Primary navigation">
                <a <?= active_nav('dashboard', $page) ?> href="index.php">Dashboard</a>
                <a <?= active_nav('profile', $page) ?> href="index.php?page=profile">Profile</a>
                <a <?= active_nav('room_overview', $page) ?> href="index.php?page=room_overview">Room Overview</a>
                <a <?= active_nav('calendar', $page) ?> href="index.php?page=calendar">Calendar</a>
                <?php if ($user['role'] === 'admin'): ?>
                    <a <?= active_nav('schedules', $page) ?> href="index.php?page=schedules">Schedules</a>
                    <a <?= active_nav('requests', $page) ?> href="index.php?page=requests">Requests</a>
                    <a <?= active_nav('audit_logs', $page) ?> href="index.php?page=audit_logs">Audit Logs</a>
                    <a <?= active_nav('professors', $page) ?> href="index.php?page=professors">Professors</a>
                    <a <?= active_nav('rooms', $page) ?> href="index.php?page=rooms">Rooms</a>
                    <a <?= active_nav('sections', $page) ?> href="index.php?page=sections">Sections</a>
                <?php else: ?>
                    <a <?= active_nav('my_schedule', $page) ?> href="index.php?page=my_schedule">My Schedule</a>
                <?php endif; ?>
                <button class="nav-button" type="button" data-logout-open>Logout</button>
            </nav>
        </header>
        <div class="modal-backdrop" data-logout-modal hidden>
            <section class="modal" role="dialog" aria-modal="true" aria-labelledby="logout-title">
                <h2 id="logout-title">Confirm logout</h2>
                <p>Are you sure you want to sign out of the room scheduler?</p>
                <div class="modal-actions">
                    <button class="button subtle" type="button" data-logout-close>Stay signed in</button>
                    <form method="post" class="logout-form" aria-label="Confirm logout">
                        <?= csrf_field() ?>
                        <button class="button danger" type="submit" name="action" value="logout">Yes, logout</button>
                    </form>
                </div>
            </section>
        </div>
        <main class="shell" id="main-content" tabindex="-1">
            <?php foreach (flashes() as $message): ?>
                <div class="alert <?= e($message['type']) ?>" role="alert"><?= e($message['message']) ?></div>
            <?php endforeach; ?>
    <?php
}

function render_footer()
{
    ?>
        </main>
    </body>
    </html>
    <?php
}

function render_dashboard($user)
{
    $today = date('Y-m-d');
    $upcomingSql = '
        SELECT s.*, p.name AS professor_name, r.code AS room_code, sec.code AS section_code
        FROM schedules s
        JOIN users p ON p.id = s.professor_id
        JOIN rooms r ON r.id = s.room_id
        JOIN sections sec ON sec.id = s.section_id
        WHERE s.schedule_date >= ? AND s.status = "scheduled"
    ';
    $params = [$today];
    if ($user['role'] !== 'admin') {
        $upcomingSql .= ' AND s.professor_id = ?';
        $params[] = $user['id'];
    }
    $upcomingSql .= ' ORDER BY s.schedule_date, s.start_time LIMIT 8';
    $upcoming = fetch_all($upcomingSql, $params);
    ?>
    <section class="page-head">
        <div>
            <h1>Dashboard</h1>
            <p>Today is <?= e(date('F j, Y')) ?>.</p>
        </div>
    </section>
    <section class="stats">
        <?php if ($user['role'] === 'admin'): ?>
            <a class="stat" href="index.php?page=schedules"><span><?= db_count('schedules', 'status = "scheduled"') ?></span><strong>Active Schedules</strong></a>
            <a class="stat" href="index.php?page=rooms"><span><?= db_count('rooms', 'status = "active"') ?></span><strong>Rooms</strong></a>
            <a class="stat" href="index.php?page=sections"><span><?= db_count('sections', 'status = "active"') ?></span><strong>Sections</strong></a>
            <a class="stat" href="index.php?page=requests"><span><?= db_count('reschedule_requests', 'status = "pending"') ?></span><strong>Pending Requests</strong></a>
        <?php else: ?>
            <?php $myCount = db_count('schedules', 'professor_id = ? AND status = "scheduled"', [(int) $user['id']]); ?>
            <?php $myPending = db_count('reschedule_requests', 'professor_id = ? AND status = "pending"', [(int) $user['id']]); ?>
            <a class="stat" href="index.php?page=my_schedule"><span><?= e($myCount) ?></span><strong>My Schedules</strong></a>
            <a class="stat" href="index.php?page=room_overview"><span><?= db_count('rooms', 'status = "active"') ?></span><strong>Rooms</strong></a>
            <a class="stat" href="index.php?page=calendar"><span><?= date('W') ?></span><strong>Week View</strong></a>
            <a class="stat" href="index.php?page=my_schedule"><span><?= e($myPending) ?></span><strong>Pending Requests</strong></a>
        <?php endif; ?>
    </section>
    <section class="panel">
        <h2>Upcoming</h2>
        <?= schedule_table($upcoming, $user['role'] === 'admin') ?>
    </section>
    <?php
}

function render_profile($user)
{
    ?>
    <section class="page-head">
        <div>
            <h1>Profile</h1>
            <p>Manage your account information and password.</p>
        </div>
    </section>
    <section class="grid two">
        <form class="panel" method="post">
            <h2>Edit Profile</h2>
            <?= csrf_field() ?>
            <input type="hidden" name="action" value="update_profile">
            <label>Name
                <input name="name" value="<?= e($user['name']) ?>" autocomplete="name" required>
            </label>
            <label>Email
                <input type="email" name="email" value="<?= e($user['email']) ?>" autocomplete="email" required>
            </label>
            <label>Department
                <input name="department" value="<?= e($user['department']) ?>" autocomplete="organization">
            </label>
            <p class="form-note">Role: <?= e(ucfirst($user['role'])) ?></p>
            <button class="button primary" type="submit">Save Profile</button>
        </form>
        <form class="panel" method="post">
            <h2>Change Password</h2>
            <?= csrf_field() ?>
            <input type="hidden" name="action" value="change_password">
            <label>Current Password
                <span class="password-field">
                    <input type="password" name="current_password" autocomplete="current-password" required>
                    <button type="button" data-toggle-password aria-label="Show password"><span aria-hidden="true">&#128065;</span></button>
                </span>
            </label>
            <label>New Password
                <span class="password-field">
                    <input type="password" name="new_password" autocomplete="new-password" minlength="8" required>
                    <button type="button" data-toggle-password aria-label="Show password"><span aria-hidden="true">&#128065;</span></button>
                </span>
            </label>
            <label>Confirm New Password
                <span class="password-field">
                    <input type="password" name="confirm_password" autocomplete="new-password" minlength="8" required>
                    <button type="button" data-toggle-password aria-label="Show password"><span aria-hidden="true">&#128065;</span></button>
                </span>
            </label>
            <button class="button primary" type="submit">Change Password</button>
        </form>
    </section>
    <?php
}

function render_week_plot($dayFilter = '', $profFilter = 0, $roomFilter = 0)
{
    $today = date('Y-m-d');
    $ref = new DateTime('today');
    if ($ref->format('w') !== '1') $ref->modify('monday this week');
    $weekDays = [];
    $dayLabels = ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'];
    for ($i = 0; $i < 7; $i++) {
        $weekDays[] = (clone $ref)->modify("+$i days")->format('Y-m-d');
    }

    $timeRows = array_merge(
        ...array_map(fn($h) => [sprintf('%02d:00', $h), sprintf('%02d:30', $h)], range(7, 20))
    );
    $timeRows[] = '21:00';
    $rowCount = count($timeRows);

    function p12($t) {
        $h = (int) substr($t, 0, 2);
        $m = substr($t, 3, 2);
        return ($h % 12 ?: 12) . ':' . $m . ($h < 12 ? ' AM' : ' PM');
    }
    function pMin($t) { return (int) substr($t, 0, 2) * 60 + (int) substr($t, 3, 2); }

    $all = fetch_all('
        SELECT s.*, p.name AS professor_name, r.code AS room_code, r.name AS room_name,
               sec.code AS section_code
        FROM schedules s
        JOIN users p ON p.id = s.professor_id
        JOIN rooms r ON r.id = s.room_id
        JOIN sections sec ON sec.id = s.section_id
        WHERE s.schedule_date >= ? AND s.schedule_date <= ?
        ORDER BY s.schedule_date, s.start_time
    ', [$weekDays[0], $weekDays[6]]);

    // apply filters
    if ($dayFilter) {
        $dnums = ['Monday'=>1, 'Tuesday'=>2, 'Wednesday'=>3, 'Thursday'=>4, 'Friday'=>5, 'Saturday'=>6, 'Sunday'=>0];
        $targetDow = $dnums[$dayFilter] ?? -1;
        if ($targetDow >= 0) {
            $all = array_values(array_filter($all, fn($s) => (int) date('w', strtotime($s['schedule_date'])) === $targetDow));
        }
    }
    if ($profFilter) {
        $all = array_values(array_filter($all, fn($s) => (int) $s['professor_id'] === $profFilter));
    }
    if ($roomFilter) {
        $all = array_values(array_filter($all, fn($s) => (int) $s['room_id'] === $roomFilter));
    }

    // build lane map (same logic as render_calendar)
    $laneMap = []; $dayLaneCount = [];
    foreach ($weekDays as $d) {
        $raw = [];
        foreach ($all as $s) {
            if ($s['schedule_date'] !== $d) continue;
            $startMin = pMin($s['start_time']);
            $endMin = pMin($s['end_time']);
            if ($endMin <= $startMin) continue;
            $sr = null; $er = null;
            foreach ($timeRows as $ri => $rt) {
                $rtMin = pMin($rt);
                if ($sr === null && $rtMin >= $startMin) $sr = $ri;
                if ($rtMin < $endMin) $er = $ri + 1;
            }
            if ($sr === null || $er === null || $er <= $sr || $sr >= $rowCount) continue;
            $raw[] = ['s' => $s, 'sr' => $sr, 'er' => $er];
        }
        usort($raw, fn($a, $b) => $a['sr'] <=> $b['sr']);
        $ends = [];
        foreach ($raw as &$r) {
            $l = 0;
            while (isset($ends[$l]) && $ends[$l] > $r['sr']) $l++;
            $ends[$l] = $r['er'];
            $r['lane'] = $l;
        }
        unset($r);
        $ml = 1;
        foreach ($raw as $r) $ml = max($ml, $r['lane'] + 1);
        $map = array_fill(0, $rowCount, []);
        $spanning = [];
        for ($ri = 0; $ri < $rowCount; $ri++) {
            foreach ($raw as $r) {
                if ($r['sr'] === $ri) {
                    $rs = $r['er'] - $r['sr'];
                    $map[$ri][$r['lane']] = ['s' => $r['s'], 'rowspan' => $rs, 'sr' => $r['sr'], 'er' => $r['er']];
                    $spanning[$r['lane']] = $rs - 1;
                }
            }
            for ($l = 0; $l < $ml; $l++) {
                if (isset($map[$ri][$l])) continue;
                if (isset($spanning[$l]) && $spanning[$l] > 0) { $map[$ri][$l] = 'skip'; $spanning[$l]--; }
                elseif (isset($spanning[$l]) && $spanning[$l] === 0) { unset($spanning[$l]); $map[$ri][$l] = null; }
                else { $map[$ri][$l] = null; }
            }
        }
        $laneMap[$d] = $map;
        $dayLaneCount[$d] = $ml;
    }

    // room colour palette
    $palette = ['#7a1118', '#11845b', '#1a6fb5', '#a15c07', '#6b3fa0', '#16a085', '#2980b9', '#8e44ad', '#d35400', '#2c3e50', '#c0392b', '#1abc9c'];
    $roomCodes = array_unique(array_map(fn($s) => $s['room_code'], $all));
    $roomStyle = '';
    $ci = 0;
    foreach ($roomCodes as $rc) {
        $roomStyle .= ".plot-block[data-room=\"$rc\"]{border-left-color:{$palette[$ci % count($palette)]}}";
        $ci++;
    }
    ?>
    <style><?= $roomStyle ?></style>
    <div class="plot-wrap">
        <table class="plot-table">
            <thead>
                <tr>
                    <th class="plot-th">Time</th>
                    <?php for ($i = 0; $i < 7; $i++):
                        $d = $weekDays[$i];
                    ?>
                        <th class="plot-th<?= $d === $today ? ' is-today' : '' ?>"
                            colspan="<?= e($dayLaneCount[$d] ?? 1) ?>">
                            <?= e($dayLabels[$i]) ?>
                            <small><?= e(date('j', strtotime($d))) ?></small>
                        </th>
                    <?php endfor; ?>
                </tr>
            </thead>
            <tbody>
                <?php for ($ri = 0; $ri < $rowCount; $ri++):
                    $rt = $timeRows[$ri];
                    $h = (int) substr($rt, 0, 2);
                    $m = (int) substr($rt, 3, 2);
                    $label = $m === 0 ? ($h % 12 ?: 12) . ':' . sprintf('%02d', $m) . ($h < 12 ? ' AM' : ' PM') : '';
                    $isHourDivider = $m === 0 && $ri !== 0;
                    $rtMin = pMin($rt);
                    $nextRtMin = $ri + 1 < $rowCount ? pMin($timeRows[$ri + 1]) : 9999;
                ?>
                    <tr class="<?= $isHourDivider ? 'plot-hr' : '' ?>">
                        <td class="plot-td plot-time"><?= $label ? e($label) : '' ?></td>
                        <?php foreach ($weekDays as $d):
                            $isToday = $d === $today;
                            $map = $laneMap[$d] ?? [];
                            $rowMap = $map[$ri] ?? [];
                            $ml = $dayLaneCount[$d] ?? 1;
                            $isPast = $d < $today || ($d === $today && $nextRtMin <= pMin(date('H:i')));
                            $isNow = $isToday && $rtMin <= pMin(date('H:i')) && $nextRtMin > pMin(date('H:i'));

                            for ($l = 0; $l < $ml; $l++):
                                $cell = $rowMap[$l] ?? null;
                                if ($cell === 'skip') continue;
                                $classes = 'plot-td';
                                if ($isPast) $classes .= ' is-past';
                                elseif ($isNow) $classes .= ' is-now';
                                else $classes .= ' is-free';

                                if ($cell !== null && $cell !== 'skip'):
                                    $s = $cell['s'];
                                    $rs = $cell['rowspan'];
                                    $tr = p12(substr($s['start_time'], 0, 5)) . ' – ' . p12(substr($s['end_time'], 0, 5));
                                ?>
                                    <td class="<?= $classes ?> <?= $isToday ? 'is-today' : '' ?>" rowspan="<?= e($rs) ?>">
                                        <div class="plot-block"
                                             data-room="<?= e($s['room_code']) ?>"
                                             title="<?= e($tr) ?> — <?= e($s['professor_name']) ?> — <?= e($s['section_code']) ?>">
                                            <strong><?= e($tr) ?></strong>
                                            <span><?= e($s['room_code']) ?></span>
                                            <small><?= e($s['professor_name']) ?> · <?= e($s['section_code']) ?></small>
                                        </div>
                                        <?php if ($isToday && $isNow): ?>
                                            <div class="now-marker"></div>
                                        <?php endif; ?>
                                    </td>
                                <?php else: ?>
                                    <td class="<?= $classes ?> <?= $isToday ? 'is-today' : '' ?>">
                                        <?php if ($isToday && $isNow): ?>
                                            <div class="now-marker"></div>
                                        <?php endif; ?>
                                    </td>
                                <?php endif; ?>
                            <?php endfor; ?>
                        <?php endforeach; ?>
                    </tr>
                <?php endfor; ?>
            </tbody>
        </table>
    </div>
    <?php
}

function render_schedules()
{
    $professors = fetch_all('SELECT * FROM users WHERE role = "professor" AND status = "active" ORDER BY name');
    $rooms = fetch_all('SELECT * FROM rooms WHERE status = "active" ORDER BY code');
    $sections = fetch_all('SELECT * FROM sections WHERE status = "active" ORDER BY code');

    // multi-filter
    $dayFilter = $_GET['day'] ?? '';
    $profFilter = (int) ($_GET['professor'] ?? 0);
    $roomFilter = (int) ($_GET['room'] ?? 0);

    $sql = '
        SELECT s.*, p.name AS professor_name, r.code AS room_code, sec.code AS section_code
        FROM schedules s
        JOIN users p ON p.id = s.professor_id
        JOIN rooms r ON r.id = s.room_id
        JOIN sections sec ON sec.id = s.section_id
    ';
    $where = [];
    $params = [];
    if ($dayFilter) {
        $dayNums = ['Monday'=>2, 'Tuesday'=>3, 'Wednesday'=>4, 'Thursday'=>5, 'Friday'=>6, 'Saturday'=>7, 'Sunday'=>1];
        $dow = $dayNums[$dayFilter] ?? 0;
        if ($dow) { $where[] = 'DAYOFWEEK(s.schedule_date) = ?'; $params[] = $dow; }
    }
    if ($profFilter) {
        $where[] = 's.professor_id = ?';
        $params[] = $profFilter;
    }
    if ($roomFilter) {
        $where[] = 's.room_id = ?';
        $params[] = $roomFilter;
    }
    if ($where) $sql .= ' WHERE ' . implode(' AND ', $where);
    $sql .= ' ORDER BY s.schedule_date DESC, s.start_time ASC LIMIT 200';
    $schedules = fetch_all($sql, $params);
    ?>
    <section class="page-head">
        <div>
            <h1>Schedules</h1>
            <p>Create class schedules and cancel classes when needed.</p>
        </div>
        <form class="head-filter" method="get">
            <input type="hidden" name="page" value="schedules">
            <select name="professor">
                <option value="">All professors</option>
                <?php foreach ($professors as $p): ?>
                    <option value="<?= e($p['id']) ?>"<?= selected($profFilter, (int) $p['id']) ?>><?= e($p['name']) ?></option>
                <?php endforeach; ?>
            </select>
            <select name="room">
                <option value="">All rooms</option>
                <?php foreach ($rooms as $r): ?>
                    <option value="<?= e($r['id']) ?>"<?= selected($roomFilter, (int) $r['id']) ?>><?= e($r['code']) ?></option>
                <?php endforeach; ?>
            </select>
            <select name="day">
                <option value="">Any day</option>
                <option value="Monday"<?= selected($dayFilter, 'Monday') ?>>Mon</option>
                <option value="Tuesday"<?= selected($dayFilter, 'Tuesday') ?>>Tue</option>
                <option value="Wednesday"<?= selected($dayFilter, 'Wednesday') ?>>Wed</option>
                <option value="Thursday"<?= selected($dayFilter, 'Thursday') ?>>Thu</option>
                <option value="Friday"<?= selected($dayFilter, 'Friday') ?>>Fri</option>
                <option value="Saturday"<?= selected($dayFilter, 'Saturday') ?>>Sat</option>
                <option value="Sunday"<?= selected($dayFilter, 'Sunday') ?>>Sun</option>
            </select>
            <button class="button" type="submit">Filter</button>
            <a class="button subtle" href="index.php?page=schedules">Clear</a>
        </form>
    </section>
    <section class="schedule-layout">
        <form class="panel schedule-form" method="post">
            <h2>New Schedule</h2>
            <?= csrf_field() ?>
            <input type="hidden" name="action" value="create_schedule">
            <div class="schedule-form-columns">
                <div>
                    <label>Professor
                        <select name="professor_id" required>
                            <?php foreach ($professors as $professor): ?>
                                <option value="<?= e($professor['id']) ?>"><?= e($professor['name']) ?></option>
                            <?php endforeach; ?>
                        </select>
                    </label>
                    <label>Room
                        <select name="room_id" required>
                            <?php foreach ($rooms as $room): ?>
                                <option value="<?= e($room['id']) ?>"><?= e($room['code'] . ' - ' . $room['name']) ?></option>
                            <?php endforeach; ?>
                        </select>
                    </label>
                </div>
                <div>
                    <label>Section
                        <select name="section_id" required>
                            <?php foreach ($sections as $section): ?>
                                <option value="<?= e($section['id']) ?>"><?= e($section['code'] . ' - ' . $section['name']) ?></option>
                            <?php endforeach; ?>
                        </select>
                    </label>
                    <div class="inline-fields">
                        <label>Day
                            <select name="day_of_week" required>
                                <option value="Monday">Monday</option>
                                <option value="Tuesday">Tuesday</option>
                                <option value="Wednesday">Wednesday</option>
                                <option value="Thursday">Thursday</option>
                                <option value="Friday">Friday</option>
                                <option value="Saturday">Saturday</option>
                                <option value="Sunday">Sunday</option>
                            </select>
                        </label>
                        <label>Start
                            <input type="time" name="start_time" step="300" required>
                        </label>
                        <label>End
                            <input type="time" name="end_time" step="300" required>
                        </label>
                    </div>
                </div>
            </div>
            <button class="button primary full" type="submit">Create Schedule</button>
        </form>
    </section>
    <section class="panel">
        <div class="panel-title">
            <h2>Week Plot</h2>
            <a class="button subtle" href="index.php?page=calendar">Full Calendar &rarr;</a>
        </div>
        <div class="plot-wrap">
            <?php render_week_plot($dayFilter, $profFilter, $roomFilter) ?>
        </div>
    </section>
    <section class="panel">
        <div class="panel-title">
            <h2>Schedule List</h2>
            <label class="search-control">Search schedules
                <input type="search" data-table-filter="#schedules-table" placeholder="Professor, room, section, status">
            </label>
        </div>
        <?= schedule_table($schedules, true) ?>
    </section>
    <?php
}

function render_my_schedule($user)
{
    $schedules = fetch_all('
        SELECT s.*, p.name AS professor_name, r.code AS room_code, sec.code AS section_code
        FROM schedules s
        JOIN users p ON p.id = s.professor_id
        JOIN rooms r ON r.id = s.room_id
        JOIN sections sec ON sec.id = s.section_id
        WHERE s.professor_id = ?
        ORDER BY s.schedule_date DESC, s.start_time ASC
        LIMIT 120
    ', [$user['id']]);

    $requests = fetch_all('
        SELECT rr.*, s.schedule_date, s.start_time, s.end_time, r.code AS room_code, sec.code AS section_code
        FROM reschedule_requests rr
        JOIN schedules s ON s.id = rr.schedule_id
        JOIN rooms r ON r.id = s.room_id
        JOIN sections sec ON sec.id = s.section_id
        WHERE rr.professor_id = ?
        ORDER BY rr.created_at DESC
        LIMIT 30
    ', [$user['id']]);
    ?>
    <section class="page-head">
        <div>
            <h1>My Schedule</h1>
            <p>View assigned classes and send reschedule requests.</p>
        </div>
    </section>
    <section class="panel">
        <div class="panel-title">
            <h2>Assigned Classes</h2>
            <label class="search-control">Search schedule
                <input type="search" data-table-filter="#schedules-table" placeholder="Date, room, section">
            </label>
        </div>
        <?= schedule_table($schedules, false, true) ?>
    </section>
    <section class="panel">
        <h2>My Requests</h2>
        <?= request_table($requests, false) ?>
    </section>
    <?php
}

function render_rooms()
{
    $rooms = fetch_all('SELECT * FROM rooms ORDER BY code');
    ?>
    <section class="page-head"><div><h1>Rooms</h1><p>Maintain room records.</p></div></section>
    <section class="grid two">
        <form class="panel" method="post">
            <h2>New Room</h2>
            <?= csrf_field() ?>
            <input type="hidden" name="action" value="create_room">
            <label>Room Code <input name="code" required placeholder="RM-101"></label>
            <label>Name <input name="name" required placeholder="Lecture Room 101"></label>
            <label>Building <input name="building" placeholder="Main Building"></label>
            <label>Capacity <input type="number" name="capacity" min="1" placeholder="40"></label>
            <button class="button primary" type="submit">Add Room</button>
        </form>
        <div class="panel">
            <div class="panel-title">
                <h2>Room List</h2>
                <label class="search-control">Search rooms
                    <input type="search" data-table-filter="#rooms-table" placeholder="Code, building, capacity">
                </label>
            </div>
            <table id="rooms-table">
                <thead><tr><th>Code</th><th>Name</th><th>Building</th><th>Capacity</th><th>Status</th></tr></thead>
                <tbody>
                    <?php foreach ($rooms as $room): ?>
                        <tr><td><?= e($room['code']) ?></td><td><?= e($room['name']) ?></td><td><?= e($room['building']) ?></td><td><?= e($room['capacity']) ?></td><td><?= status_badge($room['status']) ?></td></tr>
                    <?php endforeach; ?>
                </tbody>
            </table>
        </div>
    </section>
    <?php
}

function render_sections()
{
    $sections = fetch_all('SELECT * FROM sections ORDER BY code');
    ?>
    <section class="page-head"><div><h1>Sections</h1><p>Maintain section records.</p></div></section>
    <section class="grid two">
        <form class="panel" method="post">
            <h2>New Section</h2>
            <?= csrf_field() ?>
            <input type="hidden" name="action" value="create_section">
            <label>Section Code <input name="code" required placeholder="BSCS-1A"></label>
            <label>Name <input name="name" required placeholder="BS Computer Science 1A"></label>
            <label>Year Level <input name="year_level" placeholder="1st Year"></label>
            <button class="button primary" type="submit">Add Section</button>
        </form>
        <div class="panel">
            <div class="panel-title">
                <h2>Section List</h2>
                <label class="search-control">Search sections
                    <input type="search" data-table-filter="#sections-table" placeholder="Code, name, year">
                </label>
            </div>
            <table id="sections-table">
                <thead><tr><th>Code</th><th>Name</th><th>Year Level</th><th>Status</th><th>Action</th></tr></thead>
                <tbody>
                    <?php foreach ($sections as $section): ?>
                        <tr>
                            <td><?= e($section['code']) ?></td>
                            <td><?= e($section['name']) ?></td>
                            <td><?= e($section['year_level']) ?></td>
                            <td><?= status_badge($section['status']) ?></td>
                            <td>
                                <details>
                                    <summary class="button subtle">Edit</summary>
                                    <form method="post" class="request-form">
                                        <?= csrf_field() ?>
                                        <input type="hidden" name="action" value="update_section">
                                        <input type="hidden" name="section_id" value="<?= e($section['id']) ?>">
                                        <label>Code <input name="code" value="<?= e($section['code']) ?>" required></label>
                                        <label>Name <input name="name" value="<?= e($section['name']) ?>" required></label>
                                        <label>Year Level <input name="year_level" value="<?= e($section['year_level']) ?>" placeholder="1st Year"></label>
                                        <button class="button primary" type="submit">Save</button>
                                    </form>
                                </details>
                            </td>
                        </tr>
                    <?php endforeach; ?>
                </tbody>
            </table>
        </div>
    </section>
    <?php
}

function render_professors()
{
    $professors = fetch_all('SELECT * FROM users WHERE role = "professor" ORDER BY name');
    ?>
    <section class="page-head"><div><h1>Professors</h1><p>Maintain professor accounts.</p></div></section>
    <section class="grid two">
        <form class="panel" method="post">
            <h2>New Professor</h2>
            <?= csrf_field() ?>
            <input type="hidden" name="action" value="create_professor">
            <label>Name <input name="name" required placeholder="Prof. Juan Dela Cruz"></label>
            <label>Email <input type="email" name="email" required placeholder="professor@example.com"></label>
            <label>Department <input name="department" placeholder="Computer Science"></label>
            <label>Temporary Password <input name="password" autocomplete="new-password" placeholder="Professor@12345"></label>
            <button class="button primary" type="submit">Add Professor</button>
        </form>
        <div class="panel">
            <div class="panel-title">
                <h2>Professor List</h2>
                <label class="search-control">Search professors
                    <input type="search" data-table-filter="#professors-table" placeholder="Name, email, department">
                </label>
            </div>
            <table id="professors-table">
                <thead><tr><th>Name</th><th>Email</th><th>Department</th><th>Status</th></tr></thead>
                <tbody>
                    <?php foreach ($professors as $professor): ?>
                        <tr><td><?= e($professor['name']) ?></td><td><?= e($professor['email']) ?></td><td><?= e($professor['department']) ?></td><td><?= status_badge($professor['status']) ?></td></tr>
                    <?php endforeach; ?>
                </tbody>
            </table>
        </div>
    </section>
    <?php
}

function render_requests()
{
    $requests = fetch_all('
        SELECT rr.*, p.name AS professor_name, s.schedule_date, s.start_time, s.end_time,
               r.code AS room_code, sec.code AS section_code
        FROM reschedule_requests rr
        JOIN users p ON p.id = rr.professor_id
        JOIN schedules s ON s.id = rr.schedule_id
        JOIN rooms r ON r.id = s.room_id
        JOIN sections sec ON sec.id = s.section_id
        ORDER BY FIELD(rr.status, "pending", "approved", "rejected"), rr.created_at DESC
        LIMIT 150
    ');
    ?>
    <section class="page-head"><div><h1>Reschedule Requests</h1><p>Approve emergency, urgency, and no-class changes.</p></div></section>
    <section class="panel">
        <div class="panel-title">
            <h2>Requests</h2>
            <label class="search-control">Search requests
                <input type="search" data-table-filter="#requests-table" placeholder="Professor, room, reason, status">
            </label>
        </div>
        <?= request_table($requests, true) ?>
    </section>
    <?php
}

function render_room_overview($user)
{
    $today = date('Y-m-d');
    $roomStats = fetch_all('
        SELECT r.id, r.code, r.name, r.building, r.capacity,
               COUNT(s.id) AS schedule_count,
               MIN(s.schedule_date) AS next_date
        FROM rooms r
        LEFT JOIN schedules s ON s.room_id = r.id
            AND s.status = "scheduled"
            AND s.schedule_date >= ?
        WHERE r.status = "active"
        GROUP BY r.id, r.code, r.name, r.building, r.capacity
        ORDER BY r.code
    ', [$today]);

    $scheduleSql = '
        SELECT s.*, p.name AS professor_name, r.code AS room_code, sec.code AS section_code
        FROM schedules s
        JOIN users p ON p.id = s.professor_id
        JOIN rooms r ON r.id = s.room_id
        JOIN sections sec ON sec.id = s.section_id
        WHERE s.schedule_date >= ? AND s.status = "scheduled"
    ';
    $params = [$today];
    if ($user['role'] !== 'admin') {
        $scheduleSql .= ' AND s.professor_id = ?';
        $params[] = $user['id'];
    }
    $scheduleSql .= ' ORDER BY s.schedule_date, s.start_time LIMIT 150';
    $schedules = fetch_all($scheduleSql, $params);

    $maxCount = max(1, ...array_map(function ($room) {
        return (int) $room['schedule_count'];
    }, $roomStats ?: [['schedule_count' => 0]]));
    ?>
    <section class="page-head">
        <div>
            <h1>Room Overview</h1>
            <p>General schedule view for every active room.</p>
        </div>
    </section>
    <section class="panel">
        <div class="panel-title">
            <h2>Room Schedule Load</h2>
            <label class="search-control">Search rooms
                <input type="search" data-room-chart-filter placeholder="Room, building">
            </label>
        </div>
        <div class="room-chart" aria-label="Room schedule chart">
            <?php foreach ($roomStats as $room): ?>
                <?php $count = (int) $room['schedule_count']; ?>
                <article class="room-bar" data-room-chart-row>
                    <div>
                        <strong><?= e($room['code']) ?></strong>
                        <span><?= e($room['name']) ?><?= $room['building'] ? ' - ' . e($room['building']) : '' ?></span>
                    </div>
                    <div class="bar-track" aria-label="<?= e($room['code']) ?> has <?= e($count) ?> scheduled classes">
                        <span style="--w: <?= e(max(6, (int) round(($count / $maxCount) * 100))) ?>%"></span>
                    </div>
                    <b><?= e($count) ?></b>
                </article>
            <?php endforeach; ?>
        </div>
    </section>
    <section class="panel">
        <div class="panel-title">
            <h2>Upcoming Room Schedules</h2>
            <label class="search-control">Search overview
                <input type="search" data-table-filter="#schedules-table" placeholder="Date, professor, room, section">
            </label>
        </div>
        <?= schedule_table($schedules, false) ?>
    </section>
    <?php
}

function render_calendar($user)
{
    $today = date('Y-m-d');
    $userId = (int) $user['id'];

    $refDate = (string) ($_GET['date'] ?? $today);
    $ref = DateTime::createFromFormat('!Y-m-d', $refDate) ?: new DateTime('today');
    if ($ref->format('w') !== '1') $ref->modify('monday this week');

    $dayLabels = ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'];
    $weekDays = [];
    for ($i = 0; $i < 7; $i++) {
        $weekDays[] = (clone $ref)->modify("+$i days")->format('Y-m-d');
    }

    $prevWeek = (clone $ref)->modify('-7 days')->format('Y-m-d');
    $nextWeek = (clone $ref)->modify('+7 days')->format('Y-m-d');
    $weekStart = $ref->format('M j, Y');
    $weekEnd   = (clone $ref)->modify('+6 days')->format('M j, Y');

    function fmt12($t) {
        $h = (int) substr($t, 0, 2);
        $m = substr($t, 3, 2);
        return ($h % 12 ?: 12) . ':' . $m . ($h < 12 ? ' AM' : ' PM');
    }
    function toMin($t) {
        return (int) substr($t, 0, 2) * 60 + (int) substr($t, 3, 2);
    }

    // --- 30-min time rows 07:00 – 19:00 ---
    $timeRows = array_merge(
        ...array_map(fn($h) => [sprintf('%02d:00', $h), sprintf('%02d:30', $h)], range(7, 20))
    );
    $timeRows[] = '21:00';
    $rowCount = count($timeRows); // 25

    // fetch schedules
    $allSchedules = fetch_all('
        SELECT s.*, p.name AS professor_name, r.code AS room_code, r.name AS room_name,
               sec.code AS section_code
        FROM schedules s
        JOIN users p ON p.id = s.professor_id
        JOIN rooms r ON r.id = s.room_id
        JOIN sections sec ON sec.id = s.section_id
        WHERE s.schedule_date >= ? AND s.schedule_date <= ?
        ORDER BY s.schedule_date, s.start_time
    ', [$weekDays[0], $weekDays[6]]);

    // per-day: build lane-based rowspan matrix
    // laneMap[day][rowIndex][laneIndex] = null (empty) | 'skip' (spanned) | ['s' => schedule, 'rowspan' => N]
    $laneMap = [];
    $dayLaneCount = [];
    foreach ($weekDays as $d) {
        // gather + compute row spans for this day
        $raw = [];
        foreach ($allSchedules as $s) {
            if ($s['schedule_date'] !== $d) continue;
            $startMin = toMin($s['start_time']);
            $endMin   = toMin($s['end_time']);
            if ($endMin <= $startMin) continue;
            $sr = null; $er = null;
            foreach ($timeRows as $ri => $rt) {
                $rtMin = toMin($rt);
                if ($sr === null && $rtMin >= $startMin) $sr = $ri;
                if ($rtMin < $endMin) $er = $ri + 1;
            }
            if ($sr === null || $er === null || $er <= $sr || $sr >= $rowCount) continue;
            $raw[] = ['s' => $s, 'sr' => $sr, 'er' => $er, 'isOwn' => (int) $s['professor_id'] === $userId];
        }

        // assign lanes
        usort($raw, fn($a, $b) => $a['sr'] <=> $b['sr']);
        $ends = [];
        foreach ($raw as &$r) {
            $l = 0;
            while (isset($ends[$l]) && $ends[$l] > $r['sr']) $l++;
            $ends[$l] = $r['er'];
            $r['lane'] = $l;
        }
        unset($r);
        $ml = 1;
        foreach ($raw as $r) $ml = max($ml, $r['lane'] + 1);

        // build row map: for each row, array of lane states
        $map = array_fill(0, $rowCount, []);
        $spanning = []; // lane => remaining rows
        for ($ri = 0; $ri < $rowCount; $ri++) {
            // start new bookings on this row
            foreach ($raw as $r) {
                if ($r['sr'] === $ri) {
                    $rowspan = $r['er'] - $r['sr'];
                    $map[$ri][$r['lane']] = ['s' => $r['s'], 'rowspan' => $rowspan, 'isOwn' => $r['isOwn'],
                                             'sr' => $r['sr'], 'er' => $r['er']];
                    $spanning[$r['lane']] = $rowspan - 1; // remaining after this row
                }
            }
            // fill empty lanes + mark spanned
            for ($l = 0; $l < $ml; $l++) {
                if (isset($map[$ri][$l])) continue; // already has a booking
                if (isset($spanning[$l]) && $spanning[$l] > 0) {
                    $map[$ri][$l] = 'skip';
                    $spanning[$l]--;
                } elseif (isset($spanning[$l]) && $spanning[$l] === 0) {
                    unset($spanning[$l]);
                    $map[$ri][$l] = null; // empty
                } else {
                    $map[$ri][$l] = null; // empty
                }
    }
}

        $laneMap[$d] = $map;
        $dayLaneCount[$d] = $ml;
    }

    $nowMin = toMin(date('H:i'));

    // room colour palette
    $palette = ['#7a1118', '#11845b', '#1a6fb5', '#a15c07', '#6b3fa0', '#16a085', '#2980b9', '#8e44ad', '#d35400', '#2c3e50', '#c0392b', '#1abc9c'];
    $roomCodes = array_unique(array_map(fn($s) => $s['room_code'], $allSchedules));
    $roomStyle = '';
    $ci = 0;
    foreach ($roomCodes as $rc) {
        $c = $palette[$ci % count($palette)];
        $roomStyle .= ".plot-block[data-room=\"$rc\"]{border-left-color:$c}";
        $ci++;
    }
    ?>
    <style><?= $roomStyle ?></style>
    <section class="page-head calendar-head">
        <div>
            <h1>Week View</h1>
            <p><?= e($weekStart) ?> – <?= e($weekEnd) ?></p>
        </div>
        <div class="calendar-actions">
            <a class="button subtle" href="index.php?page=calendar&date=<?= e($prevWeek) ?>">&larr; Prev</a>
            <a class="button subtle" href="index.php?page=calendar&date=<?= e($today) ?>">Today</a>
            <a class="button subtle" href="index.php?page=calendar&date=<?= e($nextWeek) ?>">Next &rarr;</a>
            <form method="get" class="head-filter jump-form">
                <input type="hidden" name="page" value="calendar">
                <input type="date" name="date" value="<?= e($refDate) ?>" title="Jump to week">
                <button class="button" type="submit">Go</button>
            </form>
        </div>
    </section>
    <section class="panel plot-panel">
        <div class="plot-wrap">
            <table class="plot-table">
                <thead>
                    <tr>
                        <th class="plot-th">Time</th>
                        <?php for ($i = 0; $i < 7; $i++):
                            $d = $weekDays[$i];
                            $mc = $dayLaneCount[$d] ?? 1;
                        ?>
                            <th class="plot-th<?= $d === $today ? ' is-today' : '' ?>"
                                colspan="<?= e($mc) ?>">
                                <?= e($dayLabels[$i]) ?>
                                <small><?= e(date('j', strtotime($d))) ?></small>
                            </th>
                        <?php endfor; ?>
                    </tr>
                </thead>
                <tbody>
                    <?php for ($ri = 0; $ri < $rowCount; $ri++):
                        $rt     = $timeRows[$ri];
                        $nextRt = $ri + 1 < $rowCount ? $timeRows[$ri + 1] : '24:00';
                        $h      = (int) substr($rt, 0, 2);
                        $m      = (int) substr($rt, 3, 2);
                        $label  = ($m === 0)
                            ? ($h % 12 ?: 12) . ':' . sprintf('%02d', $m) . ($h < 12 ? ' AM' : ' PM')
                            : '';
                        $isHourDivider = $m === 0 && $ri !== 0;
                        $rtMin  = toMin($rt);
                        $nextRtMin = toMin($nextRt);
                    ?>
                        <tr class="<?= $isHourDivider ? 'plot-hr' : '' ?>">
                            <td class="plot-td plot-time"><?= $label ? e($label) : '' ?></td>
                            <?php foreach ($weekDays as $d):
                                $isToday = $d === $today;
                                $map     = $laneMap[$d] ?? [];
                                $rowMap  = $map[$ri] ?? [];
                                $ml      = $dayLaneCount[$d] ?? 1;
                                $isPast  = $d < $today || ($d === $today && $nextRtMin <= $nowMin);
                                $isNow   = $isToday && $rtMin <= $nowMin && $nextRtMin > $nowMin;

                                for ($l = 0; $l < $ml; $l++):
                                    $cell = $rowMap[$l] ?? null;
                                    if ($cell === 'skip') continue; // spanned from above

                                    $classes = 'plot-td';
                                    if ($isPast) $classes .= ' is-past';
                                    elseif ($isNow) $classes .= ' is-now';
                                    else $classes .= ' is-free';

                                    if ($cell !== null && $cell !== 'skip'):
                                        // booking cell with rowspan
                                        $s = $cell['s'];
                                        $rowspan = $cell['rowspan'];
                                        $timeRange = fmt12(substr($s['start_time'], 0, 5)) . ' – ' . fmt12(substr($s['end_time'], 0, 5));
                                        $isPastB = $d < $today || ($d === $today && $cell['er'] <= $nowMin);
                                        $isNowB  = $isToday && $cell['sr'] <= $nowMin && $cell['er'] > $nowMin;
                                        $bcls = 'plot-block';
                                        if ($isPastB) $bcls .= ' is-past';
                                        if ($isNowB)  $bcls .= ' is-now';
                                        if ($cell['isOwn']) $bcls .= ' is-own';
                                    ?>
                                        <td class="<?= $classes ?> <?= $isToday ? 'is-today' : '' ?>" rowspan="<?= e($rowspan) ?>">
                                            <div class="<?= $bcls ?>"
                                                 data-room="<?= e($s['room_code']) ?>"
                                                 title="<?= e($timeRange) ?> — <?= e($s['professor_name']) ?> — <?= e($s['section_code']) ?>">
                                                <strong><?= e($timeRange) ?></strong>
                                                <span><?= e($s['room_code']) ?></span>
                                                <small><?= e($s['professor_name']) ?> · <?= e($s['section_code']) ?></small>
                                            </div>
                                            <?php if ($isToday && $isNow): ?>
                                                <div class="now-marker"></div>
                                            <?php endif; ?>
                                        </td>
                                    <?php else: ?>
                                        <td class="<?= $classes ?> <?= $isToday ? 'is-today' : '' ?>">
                                            <?php if ($isToday && $isNow): ?>
                                                <div class="now-marker"></div>
                                            <?php endif; ?>
                                        </td>
                                    <?php endif; ?>
                                <?php endfor; ?>
                            <?php endforeach; ?>
                        </tr>
                    <?php endfor; ?>
                </tbody>
            </table>
        </div>
    </section>
    <?php
}

function render_audit_logs()
{
    $filters = [
        'q' => trim((string) ($_GET['q'] ?? '')),
        'action' => trim((string) ($_GET['action'] ?? '')),
    ];
    $logs = AuditLog::latest($filters, 200);
    $actions = AuditLog::actions();
    ?>
    <section class="page-head">
        <div>
            <h1>Audit Logs</h1>
            <p>Review administrative and account activity.</p>
        </div>
        <form class="head-filter" method="get">
            <input type="hidden" name="page" value="audit_logs">
            <input name="q" value="<?= e($filters['q']) ?>" placeholder="Search actor, action, summary">
            <select name="action">
                <option value="">All actions</option>
                <?php foreach ($actions as $action): ?>
                    <option value="<?= e($action['action']) ?>" <?= selected($filters['action'], $action['action']) ?>><?= e($action['action']) ?></option>
                <?php endforeach; ?>
            </select>
            <button class="button" type="submit">Filter</button>
            <a class="button subtle" href="index.php?page=audit_logs">Clear</a>
        </form>
    </section>
    <section class="panel">
        <div class="panel-title">
            <h2>Activity</h2>
            <label class="search-control">Search visible logs
                <input type="search" data-table-filter="#audit-table" placeholder="Actor, summary, IP">
            </label>
        </div>
        <div class="table-wrap" role="region" aria-label="Audit logs" tabindex="0">
            <table id="audit-table">
                <thead><tr><th>Date</th><th>Actor</th><th>Action</th><th>Summary</th><th>Target</th><th>IP Address</th></tr></thead>
                <tbody>
                    <?php if (!$logs): ?>
                        <tr><td colspan="6" class="empty">No audit logs found.</td></tr>
                    <?php endif; ?>
                    <?php foreach ($logs as $log): ?>
                        <tr>
                            <td><?= e($log['created_at']) ?></td>
                            <td><?= e($log['actor_name']) ?><small><?= e($log['actor_role']) ?></small></td>
                            <td><?= e($log['action']) ?></td>
                            <td><?= e($log['summary']) ?></td>
                            <td><?= e(trim(($log['target_type'] ?? '') . ' #' . ($log['target_id'] ?? ''), ' #')) ?></td>
                            <td><?= e($log['ip_address']) ?></td>
                        </tr>
                    <?php endforeach; ?>
                </tbody>
            </table>
        </div>
    </section>
    <?php
}

function schedule_table($schedules, $admin = false, $allowRequest = false)
{
    ob_start();
    ?>
    <div class="table-wrap" role="region" aria-label="Schedules" tabindex="0">
        <table id="schedules-table">
            <caption class="sr-only">Schedules</caption>
            <thead>
                <tr>
                    <th>Day</th><th>Time</th><th>Professor</th><th>Room</th><th>Section</th><th>Status</th><?php if ($admin || $allowRequest): ?><th>Action</th><?php endif; ?>
                </tr>
            </thead>
            <tbody>
                <?php if (!$schedules): ?>
                    <tr><td colspan="<?= $admin || $allowRequest ? 7 : 6 ?>" class="empty">No schedules found.</td></tr>
                <?php endif; ?>
                <?php foreach ($schedules as $schedule):
                    $ts = strtotime($schedule['schedule_date']);
                    $dayName = $ts ? date('l', $ts) : '';
                ?>
                    <tr>
                        <td><?= e($dayName ? $dayName . ' ' . date('M j', $ts) : $schedule['schedule_date']) ?></td>
                        <td><?= e(format_time($schedule['start_time']) . ' - ' . format_time($schedule['end_time'])) ?></td>
                        <td><?= e($schedule['professor_name']) ?></td>
                        <td><?= e($schedule['room_code']) ?></td>
                        <td><?= e($schedule['section_code']) ?></td>
                        <td>
                            <?= status_badge($schedule['status']) ?>
                        </td>
                            <?php if ($admin): ?>
                            <td>
                                <?php if ($schedule['status'] === 'scheduled'): ?>
                                    <div class="actions-group">
                                        <details>
                                            <summary class="button subtle">Reschedule</summary>
                                            <form method="post" class="request-form">
                                                <?= csrf_field() ?>
                                                <input type="hidden" name="action" value="reschedule_schedule">
                                                <input type="hidden" name="schedule_id" value="<?= e($schedule['id']) ?>">
                                                <label>Date <input type="date" name="requested_date" required></label>
                                                <label>Start <input type="time" name="requested_start_time" step="300" required></label>
                                                <label>End <input type="time" name="requested_end_time" step="300" required></label>
                                                <button class="button primary" type="submit">Save Reschedule</button>
                                            </form>
                                        </details>
                                        <form method="post" class="compact-form cancel-form" data-confirm="Cancel this schedule? This cannot be undone.">
                                            <?= csrf_field() ?>
                                            <input type="hidden" name="action" value="cancel_schedule">
                                            <input type="hidden" name="schedule_id" value="<?= e($schedule['id']) ?>">
                                            <button class="button danger" type="submit">Cancel</button>
                                        </form>
                                    </div>
                                <?php endif; ?>
                            </td>
                        <?php elseif ($allowRequest): ?>
                            <td>
                                <?php if ($schedule['status'] === 'scheduled'): ?>
                                    <details>
                                        <summary class="button subtle">Request</summary>
                                        <form method="post" class="request-form">
                                            <?= csrf_field() ?>
                                            <input type="hidden" name="action" value="request_reschedule">
                                            <input type="hidden" name="schedule_id" value="<?= e($schedule['id']) ?>">
                                            <label>Date <input type="date" name="requested_date" required></label>
                                            <label>Start <input type="time" name="requested_start_time" step="300" required></label>
                                            <label>End <input type="time" name="requested_end_time" step="300" required></label>
                                            <label>Reason
                                                <select name="reason_type" required>
                                                    <option value="no_classes">No classes announcement</option>
                                                    <option value="emergency">Emergency</option>
                                                    <option value="urgency">Urgency</option>
                                                    <option value="other">Other</option>
                                                </select>
                                            </label>
                                            <button class="button primary" type="submit">Send Request</button>
                                        </form>
                                    </details>
                                <?php endif; ?>
                            </td>
                        <?php endif; ?>
                    </tr>
                <?php endforeach; ?>
            </tbody>
        </table>
    </div>
    <?php
    return ob_get_clean();
}

function request_table($requests, $admin = false)
{
    ob_start();
    ?>
    <div class="table-wrap" role="region" aria-label="Reschedule requests" tabindex="0">
        <table id="requests-table">
            <caption class="sr-only">Reschedule requests</caption>
            <thead>
                <tr>
                    <?php if ($admin): ?><th>Professor</th><?php endif; ?>
                    <th>Current</th><th>Requested</th><th>Reason</th><th>Status</th><?php if ($admin): ?><th>Action</th><?php endif; ?>
                </tr>
            </thead>
            <tbody>
                <?php if (!$requests): ?>
                    <tr><td colspan="<?= $admin ? 6 : 4 ?>" class="empty">No requests found.</td></tr>
                <?php endif; ?>
                <?php foreach ($requests as $request): ?>
                    <tr>
                        <?php if ($admin): ?><td><?= e($request['professor_name']) ?></td><?php endif; ?>
                        <td><?= e($request['schedule_date']) ?> <small><?= e(format_time($request['start_time']) . ' - ' . format_time($request['end_time'])) ?></small><br><?= e($request['room_code']) ?> · <?= e($request['section_code']) ?></td>
                        <td><?= e($request['requested_date'] . ' ' . format_time($request['requested_start_time']) . '-' . format_time($request['requested_end_time'])) ?></td>
                        <td><strong><?= e(str_replace('_', ' ', ucfirst($request['reason_type']))) ?></strong><small><?= e($request['reason']) ?></small></td>
                        <td><?= status_badge($request['status']) ?><?php if (!empty($request['admin_note'])): ?><small><?= e($request['admin_note']) ?></small><?php endif; ?></td>
                        <?php if ($admin): ?>
                            <td>
                                <?php if ($request['status'] === 'pending'): ?>
                                    <form method="post" class="compact-form" data-confirm="Approve or reject this reschedule request?">
                                        <?= csrf_field() ?>
                                        <input type="hidden" name="request_id" value="<?= e($request['id']) ?>">
                                        <input name="admin_note" placeholder="Admin note">
                                        <button class="button primary" type="submit" name="action" value="approve_request">Approve</button>
                                        <button class="button danger" type="submit" name="action" value="reject_request">Reject</button>
                                    </form>
                                <?php endif; ?>
                            </td>
                        <?php endif; ?>
                    </tr>
                <?php endforeach; ?>
            </tbody>
        </table>
    </div>
    <?php
    return ob_get_clean();
}

function ensure_password_reset_table()
{
    Database::pdo()->exec('
        CREATE TABLE IF NOT EXISTS password_reset_tokens (
            id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
            user_id INT UNSIGNED NOT NULL,
            token_hash CHAR(64) NOT NULL UNIQUE,
            expires_at DATETIME NOT NULL,
            used_at DATETIME NULL,
            created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
            INDEX idx_password_reset_tokens_user (user_id),
            INDEX idx_password_reset_tokens_expires (expires_at),
            CONSTRAINT fk_password_reset_tokens_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
    ');
}

function create_password_reset_link($userId)
{
    ensure_password_reset_table();
    $token = bin2hex(random_bytes(32));
    $tokenHash = hash('sha256', $token);

    $cleanup = Database::pdo()->prepare('
        UPDATE password_reset_tokens
        SET used_at = NOW()
        WHERE user_id = ? AND used_at IS NULL
    ');
    $cleanup->execute([$userId]);

    $stmt = Database::pdo()->prepare('
        INSERT INTO password_reset_tokens (user_id, token_hash, expires_at)
        VALUES (?, ?, DATE_ADD(NOW(), INTERVAL 30 MINUTE))
    ');
    $stmt->execute([$userId, $tokenHash]);

    return 'index.php?page=reset_password&token=' . urlencode($token);
}

function is_valid_password_reset_token($token)
{
    if (!is_string($token) || !preg_match('/^[a-f0-9]{64}$/', $token)) {
        return false;
    }

    ensure_password_reset_table();
    $stmt = Database::pdo()->prepare('
        SELECT prt.id
        FROM password_reset_tokens prt
        JOIN users u ON u.id = prt.user_id
        WHERE prt.token_hash = ?
          AND prt.used_at IS NULL
          AND prt.expires_at > NOW()
          AND u.status = "active"
        LIMIT 1
    ');
    $stmt->execute([hash('sha256', $token)]);

    return (bool) $stmt->fetch();
}

function consume_password_reset_token($token, $newPassword)
{
    if (!is_valid_password_reset_token($token)) {
        throw new RuntimeException('That reset link is invalid or expired. Please request a new one.');
    }

    $pdo = Database::pdo();
    $pdo->beginTransaction();

    try {
        $stmt = $pdo->prepare('
            SELECT prt.id AS token_id, u.id, u.email
            FROM password_reset_tokens prt
            JOIN users u ON u.id = prt.user_id
            WHERE prt.token_hash = ?
              AND prt.used_at IS NULL
              AND prt.expires_at > NOW()
              AND u.status = "active"
            LIMIT 1
            FOR UPDATE
        ');
        $stmt->execute([hash('sha256', $token)]);
        $resetUser = $stmt->fetch();

        if (!$resetUser) {
            throw new RuntimeException('That reset link is invalid or expired. Please request a new one.');
        }

        $updateUser = $pdo->prepare('UPDATE users SET password_hash = ? WHERE id = ?');
        $updateUser->execute([password_hash($newPassword, PASSWORD_DEFAULT), $resetUser['id']]);

        $updateToken = $pdo->prepare('UPDATE password_reset_tokens SET used_at = NOW() WHERE id = ?');
        $updateToken->execute([$resetUser['token_id']]);

        $pdo->commit();
        return $resetUser;
    } catch (Throwable $e) {
        if ($pdo->inTransaction()) {
            $pdo->rollBack();
        }
        throw $e;
    }
}
