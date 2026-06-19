<?php

require_once __DIR__ . '/lib/security.php';
require_once __DIR__ . '/lib/Database.php';
require_once __DIR__ . '/lib/helpers.php';

send_security_headers();
start_secure_session();

$installed = false;
$error = null;
$alreadyInstalled = installer_has_users();
$installerLocked = $alreadyInstalled && getenv('INSTALLER_ENABLED') !== '1';

if (($_SERVER['REQUEST_METHOD'] ?? 'GET') === 'POST') {
    try {
        verify_csrf();
        if ($installerLocked) {
            throw new RuntimeException('Installer is locked because the system already has users. Set INSTALLER_ENABLED=1 temporarily only when you intentionally need repair access.');
        }

        $config = Database::config();
        $database = preg_replace('/[^a-zA-Z0-9_]/', '', $config['database']);

        if ($database === '') {
            throw new RuntimeException('Invalid database name in config/database.php.');
        }

        $server = Database::connect(false);
        $server->exec('CREATE DATABASE IF NOT EXISTS `' . $database . '` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci');

        $pdo = Database::connect($database);
        $schema = file_get_contents(__DIR__ . '/database/schema.sql');
        foreach (array_filter(array_map('trim', explode(';', $schema))) as $statement) {
            $pdo->exec($statement);
        }

        $count = (int) $pdo->query('SELECT COUNT(*) FROM users')->fetchColumn();
        if ($count === 0) {
            $adminHash = password_hash('Admin@12345', PASSWORD_DEFAULT);
            $profHash = password_hash('Professor@12345', PASSWORD_DEFAULT);

            $stmt = $pdo->prepare('INSERT INTO users (name, email, password_hash, role, department) VALUES (?, ?, ?, ?, ?)');
            $stmt->execute(['System Admin', 'admin@example.com', $adminHash, 'admin', 'Registrar']);
            $seedProfessors = [
                ['Prof. Ada Santos', 'ada@example.com', 'Computer Science'],
                ['Prof. Grace Cruz', 'grace@example.com', 'Information Systems'],
                ['Prof. Maria Reyes', 'maria.reyes@example.com', 'Computer Science'],
                ['Prof. Jose Mendoza', 'jose.mendoza@example.com', 'Information Technology'],
                ['Prof. Elena Garcia', 'elena.garcia@example.com', 'Business Administration'],
                ['Prof. Ramon Villanueva', 'ramon.villanueva@example.com', 'General Education'],
                ['Prof. Liza Aquino', 'liza.aquino@example.com', 'Mathematics'],
                ['Prof. Carlo Navarro', 'carlo.navarro@example.com', 'Computer Engineering'],
                ['Prof. Teresa Lim', 'teresa.lim@example.com', 'English'],
                ['Prof. Miguel Flores', 'miguel.flores@example.com', 'Social Sciences'],
                ['Prof. Ana Castillo', 'ana.castillo@example.com', 'Information Systems'],
                ['Prof. Daniel Bautista', 'daniel.bautista@example.com', 'Physical Education'],
                ['Prof. Sofia Ramos', 'sofia.ramos@example.com', 'Research'],
                ['Prof. Victor Cruz', 'victor.cruz@example.com', 'Computer Science'],
                ['Prof. Nina Dizon', 'nina.dizon@example.com', 'Information Technology'],
                ['Prof. Paulo Santiago', 'paulo.santiago@example.com', 'General Education'],
                ['Prof. Clarissa Torres', 'clarissa.torres@example.com', 'Business Administration'],
                ['Prof. Noel Gagolingan','boogerman@gmail.com','Information Technology'],
            ];

            foreach ($seedProfessors as $professor) {
                $stmt->execute([$professor[0], $professor[1], $profHash, 'professor', $professor[2]]);
            }

            $stmt = $pdo->prepare('INSERT INTO rooms (code, name, building, capacity) VALUES (?, ?, ?, ?)');
            $stmt->execute(['LAB-101', 'Computer Laboratory 101', 'Main Building', 35]);
            $stmt->execute(['RM-204', 'Lecture Room 204', 'Academic Building', 45]);
            $stmt->execute(['AUD-1', 'Auditorium 1', 'Annex', 120]);

            $stmt = $pdo->prepare('INSERT INTO sections (code, name, year_level) VALUES (?, ?, ?)');
            $stmt->execute(['BSCS-1A', 'BS Computer Science 1A', '1st Year']);
            $stmt->execute(['BSIT-2B', 'BS Information Technology 2B', '2nd Year']);
            $stmt->execute(['BSIS-3A', 'BS Information Systems 3A', '3rd Year']);
        } else {
            $profHash = password_hash('Professor@12345', PASSWORD_DEFAULT);
            $seedProfessors = [
                ['Prof. Maria Reyes', 'maria.reyes@example.com', 'Computer Science'],
                ['Prof. Jose Mendoza', 'jose.mendoza@example.com', 'Information Technology'],
                ['Prof. Elena Garcia', 'elena.garcia@example.com', 'Business Administration'],
                ['Prof. Ramon Villanueva', 'ramon.villanueva@example.com', 'General Education'],
                ['Prof. Liza Aquino', 'liza.aquino@example.com', 'Mathematics'],
                ['Prof. Carlo Navarro', 'carlo.navarro@example.com', 'Computer Engineering'],
                ['Prof. Teresa Lim', 'teresa.lim@example.com', 'English'],
                ['Prof. Miguel Flores', 'miguel.flores@example.com', 'Social Sciences'],
                ['Prof. Ana Castillo', 'ana.castillo@example.com', 'Information Systems'],
                ['Prof. Daniel Bautista', 'daniel.bautista@example.com', 'Physical Education'],
                ['Prof. Sofia Ramos', 'sofia.ramos@example.com', 'Research'],
                ['Prof. Victor Cruz', 'victor.cruz@example.com', 'Computer Science'],
                ['Prof. Nina Dizon', 'nina.dizon@example.com', 'Information Technology'],
                ['Prof. Paulo Santiago', 'paulo.santiago@example.com', 'General Education'],
                ['Prof. Clarissa Torres', 'clarissa.torres@example.com', 'Business Administration'],
            ];
            $exists = $pdo->prepare('SELECT COUNT(*) FROM users WHERE email = ?');
            $insert = $pdo->prepare('INSERT INTO users (name, email, password_hash, role, department) VALUES (?, ?, ?, "professor", ?)');

            foreach ($seedProfessors as $professor) {
                $exists->execute([$professor[1]]);
                if ((int) $exists->fetchColumn() === 0) {
                    $insert->execute([$professor[0], $professor[1], $profHash, $professor[2]]);
                }
            }
        }

        $installed = true;
        $alreadyInstalled = true;
        $installerLocked = getenv('INSTALLER_ENABLED') !== '1';
    } catch (Throwable $e) {
        $error = $e->getMessage();
    }
}

function installer_has_users()
{
    try {
        $pdo = Database::connect(true);
        $stmt = $pdo->query("SHOW TABLES LIKE 'users'");
        if (!$stmt->fetchColumn()) {
            return false;
        }

        return (int) $pdo->query('SELECT COUNT(*) FROM users')->fetchColumn() > 0;
    } catch (Throwable $e) {
        return false;
    }
}
?>
<!doctype html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>Install Room Scheduler</title>
    <link rel="stylesheet" href="assets/app.css">
</head>
<body class="login-body">
    <main class="login-panel">
        <h1>Room Scheduler Installer</h1>
        <?php if ($error): ?>
            <div class="alert error" role="alert"><?= e($error) ?></div>
        <?php endif; ?>
        <?php if ($installed): ?>
            <div class="alert success" role="status">Database is ready.</div>
            <a class="button primary full" href="index.php">Go to login</a>
        <?php elseif ($installerLocked): ?>
            <div class="alert warning" role="status">Installer is locked because the system already has users.</div>
            <a class="button primary full" href="index.php">Go to login</a>
        <?php else: ?>
            <p class="muted">This will create the configured MySQL/MariaDB database, tables, and starter accounts.</p>
            <form method="post">
                <?= csrf_field() ?>
                <button class="button primary full" type="submit">Install / Repair Database</button>
            </form>
        <?php endif; ?>
    </main>
</body>
</html>
