<?php
declare(strict_types=1);

require __DIR__ . '/vendor/autoload.php';

use Dotenv\Dotenv;
use MongoDB\Client;
use MongoDB\BSON\ObjectId;
use MongoDB\BSON\UTCDateTime;

$dotenv = Dotenv::createImmutable(__DIR__);
$dotenv->load();

// ---------- CONFIG ----------
$PORT = (int)(getenv('PORT') ?: 3000);
$SESSION_SECRET = getenv('SESSION_SECRET') ?: '';
$GITHUB_CLIENT_ID = 'Ov23li9thdgq9rpiRGkj';
$GITHUB_CLIENT_SECRET = getenv('GITHUB_CLIENT_SECRET') ?: 'fc2b368c703a481b917c6bb22e27c463178b3db7';
$APP_BASE_URL = getenv('APP_BASE_URL') ?: 'https://my-2-4e3500679bf4.herokuapp.com';
$MONGODB_URI = getenv('MONGODB_URI') ?: '';
$HEROKU_API_KEY = getenv('HEROKU_API_KEY') ?: '';
$ADMIN_EMAIL = strtolower(trim(getenv('ADMIN_EMAIL') ?: ''));

if (!$MONGODB_URI || !$HEROKU_API_KEY || strlen($SESSION_SECRET) < 32) {
    http_response_code(500);
    echo json_encode(['success' => false, 'message' => 'Missing MONGODB_URI / HEROKU_API_KEY or SESSION_SECRET is shorter than 32 characters.']);
    exit;
}

// ---------- SESSION (cookie based, stateless-ish w/ Mongo store not required) ----------
session_set_cookie_params([
    'lifetime' => 86400,
    'path' => '/',
    'httponly' => true,
    'secure' => getenv('APP_ENV') === 'production',
    'samesite' => 'Lax'
]);
session_name('sasiya.sid');
session_start();

// ---------- DB ----------
$mongoUriParts = parse_url($MONGODB_URI);
$dbName = ltrim($mongoUriParts['path'] ?? '', '/') ?: 'sasiya';
$client = new Client($MONGODB_URI);
$db = $client->selectDatabase($dbName);
$usersCol = $db->selectCollection('users');
$appsCol = $db->selectCollection('hosted_apps');
$auditCol = $db->selectCollection('audits');

// ---------- HELPERS ----------
function base_url(): string { global $APP_BASE_URL; return rtrim($APP_BASE_URL, '/'); }
function valid_email(?string $e): bool { return is_string($e) && filter_var($e, FILTER_VALIDATE_EMAIL) && strlen($e) <= 254; }
function valid_app_name(?string $n): bool {
    return is_string($n) && strlen($n) >= 3 && strlen($n) <= 30
        && preg_match('/^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/', $n);
}
function json_out(array $data, int $status = 200): void {
    http_response_code($status);
    header('Content-Type: application/json');
    echo json_encode($data);
    exit;
}
function read_body(): array {
    $raw = file_get_contents('php://input');
    $j = json_decode($raw, true);
    return is_array($j) ? $j : ($_POST ?: []);
}
function same_origin_ok(): bool {
    $o = $_SERVER['HTTP_ORIGIN'] ?? '';
    if (!$o) return true;
    $oh = parse_url($o, PHP_URL_HOST);
    $rh = explode(':', $_SERVER['HTTP_HOST'] ?? '')[0];
    return $oh === $rh;
}
function require_same_origin(): void {
    if (!same_origin_ok()) json_out(['success' => false, 'message' => 'Cross-origin request blocked.'], 403);
}
function require_auth(): array {
    if (empty($_SESSION['user'])) json_out(['success' => false, 'message' => 'Please log in.'], 401);
    return $_SESSION['user'];
}
function require_admin(): array {
    $u = require_auth();
    if (($u['role'] ?? '') !== 'admin') json_out(['success' => false, 'message' => 'Admin access required.'], 403);
    return $u;
}
function gh_headers(string $token = ''): array {
    $h = ['Accept: application/vnd.github+json', 'User-Agent: Sasiya-Host-V2'];
    if ($token) $h[] = "Authorization: Bearer {$token}";
    return $h;
}
function http_req(string $method, string $url, array $opts = []): array {
    $ch = curl_init($url);
    $headers = $opts['headers'] ?? [];
    curl_setopt_array($ch, [
        CURLOPT_CUSTOMREQUEST => strtoupper($method),
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_FOLLOWLOCATION => true,
        CURLOPT_TIMEOUT => $opts['timeout'] ?? 30,
        CURLOPT_HTTPHEADER => $headers,
    ]);
    if (array_key_exists('body', $opts)) curl_setopt($ch, CURLOPT_POSTFIELDS, $opts['body']);
    $body = curl_exec($ch);
    $status = curl_getinfo($ch, CURLINFO_HTTP_CODE);
    $err = curl_error($ch);
    curl_close($ch);
    return ['status' => $status, 'body' => (string)$body, 'error' => $err, 'json' => json_decode((string)$body, true)];
}
function get_dyno_ram(string $size): string {
    $map = [
        'free' => '512 MB', 'eco' => '512 MB', 'hobby' => '512 MB', 'basic' => '512 MB',
        'standard-1x' => '512 MB', 'standard-2x' => '1024 MB (1 GB)',
        'performance-m' => '2560 MB (2.5 GB)', 'performance-l' => '14336 MB (14 GB)',
        'private-s' => '1024 MB (1 GB)', 'private-m' => '2560 MB (2.5 GB)', 'private-l' => '14336 MB (14 GB)'
    ];
    return $map[strtolower($size)] ?? '512 MB';
}
function format_log_lines(string $raw): array {
    $lines = array_filter(array_map('rtrim', preg_split("/\r?\n/", $raw)));
    $out = []; $i = 0;
    foreach ($lines as $line) {
        $i++;
        if (preg_match('/^(\S+)\s+([^\s]+)\s+-\s+(.*)$/', $line, $m)) {
            $out[] = ['id' => $i, 'timestamp' => $m[1], 'source' => $m[2], 'message' => $m[3], 'raw' => $line];
        } else {
            $out[] = ['id' => $i, 'timestamp' => '', 'source' => 'app', 'message' => $line, 'raw' => $line];
        }
    }
    return $out;
}
function audit(?array $u, string $action, string $target = '', string $detail = ''): void {
    global $auditCol;
    try {
        $auditCol->insertOne([
            'actorEmail' => $u['email'] ?? 'system',
            'action' => $action,
            'target' => $target,
            'detail' => substr($detail, 0, 500),
            'createdAt' => new UTCDateTime()
        ]);
    } catch (Throwable) {}
}

// ---------- HEROKU ----------
$herokuReq = function (string $method, string $path, ?array $body = null, int $timeout = 30) use ($HEROKU_API_KEY): array {
    $headers = [
        'Authorization: Bearer ' . $HEROKU_API_KEY,
        'Accept: application/vnd.heroku+json; version=3',
        'Content-Type: application/json'
    ];
    $opts = ['headers' => $headers, 'timeout' => $timeout];
    if ($body !== null) $opts['body'] = json_encode($body);
    $r = http_req($method, 'https://api.heroku.com' . $path, $opts);
    if ($r['status'] >= 400) {
        $msg = $r['json']['message'] ?? 'Heroku request failed';
        throw new Exception($msg, $r['status']);
    }
    return $r['json'] ?? [];
};

// ---------- GITHUB ----------
function gh_exchange_code(string $code): ?string {
    global $GITHUB_CLIENT_ID, $GITHUB_CLIENT_SECRET;
    $r = http_req('POST', 'https://github.com/login/oauth/access_token', [
        'headers' => ['Accept: application/json', 'Content-Type: application/json'],
        'body' => json_encode(['client_id' => $GITHUB_CLIENT_ID, 'client_secret' => $GITHUB_CLIENT_SECRET, 'code' => $code]),
        'timeout' => 15
    ]);
    return $r['json']['access_token'] ?? null;
}
function gh_user(string $token): ?array {
    $r = http_req('GET', 'https://api.github.com/user', ['headers' => gh_headers($token), 'timeout' => 15]);
    return $r['status'] < 300 ? ($r['json'] ?? []) : null;
}
function gh_email(string $token, array $u): ?string {
    $e = strtolower(trim($u['email'] ?? ''));
    if (valid_email($e)) return $e;
    $r = http_req('GET', 'https://api.github.com/user/emails', ['headers' => gh_headers($token), 'timeout' => 15]);
    $list = is_array($r['json']) ? $r['json'] : [];
    $primary = null;
    foreach ($list as $item) if (($item['primary'] ?? false) && ($item['verified'] ?? false)) { $primary = $item; break; }
    if (!$primary) foreach ($list as $item) if ($item['verified'] ?? false) { $primary = $item; break; }
    if (!$primary && $list) $primary = $list[0];
    if ($primary && valid_email($primary['email'] ?? null)) return strtolower(trim($primary['email']));
    if (!empty($u['login'])) return strtolower($u['login']) . '@users.noreply.github.com';
    return null;
}

// ---------- DEPLOYER ----------
function deploy_to_heroku(callable $herokuReq, array $record, string $token = '', string $actor = 'system'): array {
    $repoFull = $record['githubRepo'] ?? '';
    $branch = $record['githubBranch'] ?? 'main';
    if (!$repoFull) throw new Exception('Select a GitHub repository first.');

    $latestSha = '';
    $brRes = http_req('GET', "https://api.github.com/repos/{$repoFull}/branches/" . rawurlencode($branch), [
        'headers' => gh_headers($token), 'timeout' => 15
    ]);
    if ($brRes['status'] < 300) $latestSha = $brRes['json']['commit']['sha'] ?? '';

    $tgz = http_req('GET', "https://codeload.github.com/{$repoFull}/tar.gz/refs/heads/" . rawurlencode($branch), [
        'headers' => gh_headers($token), 'timeout' => 60
    ]);
    if ($tgz['status'] >= 300) throw new Exception("Failed to fetch GitHub repository ({$tgz['status']}).");
    $raw = $tgz['body'];
    if (strlen($raw) < 16) throw new Exception('Downloaded GitHub archive is empty.');

    $tmp = sys_get_temp_dir() . '/sasiya-' . bin2hex(random_bytes(8));
    mkdir($tmp, 0775, true);
    $tgzPath = $tmp . '/repo.tgz';
    $exDir = $tmp . '/extracted';
    $archivePath = $tmp . '/source.tgz';
    mkdir($exDir, 0775, true);
    file_put_contents($tgzPath, $raw);

    try {
        exec('tar -xzf ' . escapeshellarg($tgzPath) . ' -C ' . escapeshellarg($exDir) . ' --strip-components=1', $o, $c);
        if ($c !== 0) throw new Exception('Failed to extract GitHub archive.');

        foreach (scandir($exDir) as $e) {
            if ($e === '.' || $e === '..') continue;
            if (is_dir($exDir . '/' . $e) && in_array($e, ['node_modules', '.git'], true)) {
                $rm = function ($d) use (&$rm) {
                    if (!is_dir($d)) return;
                    foreach (scandir($d) as $i) {
                        if ($i === '.' || $i === '..') continue;
                        $p = $d . '/' . $i;
                        is_dir($p) ? $rm($p) : @unlink($p);
                    }
                    @rmdir($d);
                };
                $rm($exDir . '/' . $e);
            }
        }

        if (!is_file($exDir . '/package.json')) throw new Exception('package.json not found in repository.');
        $pkg = json_decode(file_get_contents($exDir . '/package.json'), true);
        if (empty($pkg['scripts']['start'])) throw new Exception('package.json must define a start script.');

        exec('tar -czf ' . escapeshellarg($archivePath) . ' -C ' . escapeshellarg($exDir) . ' .', $o2, $c2);
        if ($c2 !== 0 || !is_file($archivePath)) throw new Exception('Failed to build archive.');
        $buf = file_get_contents($archivePath);
        if (!$buf) throw new Exception('Failed to build archive.');

        $appName = $record['herokuAppName'];
        $source = $herokuReq('POST', '/apps/' . rawurlencode($appName) . '/sources');
        $putUrl = $source['source_blob']['put_url'];
        $ch = curl_init($putUrl);
        curl_setopt_array($ch, [
            CURLOPT_CUSTOMREQUEST => 'PUT',
            CURLOPT_POSTFIELDS => $buf,
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_TIMEOUT => 120,
            CURLOPT_HTTPHEADER => ['Content-Length: ' . strlen($buf), 'Content-Type:']
        ]);
        $resp = curl_exec($ch);
        $st = curl_getinfo($ch, CURLINFO_HTTP_CODE);
        curl_close($ch);
        if ($st < 200 || $st >= 300) throw new Exception("Source upload failed ({$st}).", $st ?: 403);

        $build = $herokuReq('POST', '/apps/' . rawurlencode($appName) . '/builds', [
            'source_blob' => ['url' => $source['source_blob']['get_url']]
        ]);

        global $appsCol;
        $upd = ['lastDeployAt' => new UTCDateTime()];
        if ($latestSha) $upd['lastCommitSha'] = $latestSha;
        $appsCol->updateOne(['_id' => $record['_id']], ['$set' => $upd]);

        audit(['email' => $actor], 'GITHUB_DEPLOY', $appName, "{$repoFull}@{$branch} build=" . ($build['id'] ?? ''));
        return $build;
    } finally {
        $rm = function ($d) use (&$rm) {
            if (!is_dir($d)) return;
            foreach (scandir($d) as $i) {
                if ($i === '.' || $i === '..') continue;
                $p = $d . '/' . $i;
                is_dir($p) ? $rm($p) : @unlink($p);
            }
            @rmdir($d);
        };
        $rm($tmp);
    }
}

// ---------- ROUTER ----------
$method = $_SERVER['REQUEST_METHOD'];
$path = rtrim(parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH) ?: '/', '/') ?: '/';

try {
    // Static
    if ($path === '/favicon.ico') { http_response_code(204); exit; }
    if ($path === '/api/health') json_out(['success' => true, 'service' => 'SASIYA HOST V2']);
    if ($path === '/' && $method === 'GET' && is_file(__DIR__ . '/index.html')) {
        readfile(__DIR__ . '/index.html'); exit;
    }

    // ============ GITHUB OAUTH LOGIN ============
    if ($path === '/api/auth/github' && $method === 'GET') {
        $state = bin2hex(random_bytes(20));
        $_SESSION['ghLoginState'] = $state;
        $params = http_build_query([
            'client_id' => $GITHUB_CLIENT_ID,
            'redirect_uri' => base_url() . '/api/auth/github/callback',
            'scope' => 'repo read:user user:email',
            'state' => $state
        ]);
        header('Location: https://github.com/login/oauth/authorize?' . $params); exit;
    }

    if ($path === '/api/auth/github/callback' && $method === 'GET') {
        $code = $_GET['code'] ?? '';
        $state = $_GET['state'] ?? '';
        $expected = $_SESSION['ghLoginState'] ?? '';
        unset($_SESSION['ghLoginState']);
        if (!$code || !$state || $state !== $expected) { header('Location: /?login_error=invalid_state'); exit; }
        $token = gh_exchange_code($code);
        if (!$token) { header('Location: /?login_error=token_failed'); exit; }
        $gu = gh_user($token);
        if (!$gu) { header('Location: /?login_error=profile_failed'); exit; }
        $email = gh_email($token, $gu);
        if (!$email) { header('Location: /?login_error=no_email'); exit; }
        $targetRole = ($ADMIN_EMAIL && $email === $ADMIN_EMAIL) ? 'admin' : 'customer';
        $ghId = (string)($gu['id'] ?? '');

        $or = [['email' => $email]];
        if ($ghId) $or[] = ['githubId' => $ghId];
        $user = $usersCol->findOne(['$or' => $or]);
        if (!$user) {
            $ins = $usersCol->insertOne([
                'email' => $email,
                'passwordHash' => password_hash(bin2hex(random_bytes(24)), PASSWORD_BCRYPT),
                'role' => $targetRole,
                'appLimit' => $targetRole === 'admin' ? 100 : 1,
                'active' => true,
                'githubId' => $ghId,
                'githubUsername' => $gu['login'] ?? '',
                'githubAvatar' => $gu['avatar_url'] ?? '',
                'githubAccessToken' => $token,
                'githubConnectedAt' => new UTCDateTime(),
                'createdAt' => new UTCDateTime()
            ]);
            $user = $usersCol->findOne(['_id' => $ins->getInsertedId()]);
        } else {
            if (empty($user['active'])) { header('Location: /?login_error=disabled'); exit; }
            $upd = [
                'githubId' => $ghId,
                'githubUsername' => $gu['login'] ?? '',
                'githubAvatar' => $gu['avatar_url'] ?? '',
                'githubAccessToken' => $token,
                'githubConnectedAt' => new UTCDateTime()
            ];
            if (($user['role'] ?? '') === 'user') $upd['role'] = 'customer';
            if ($targetRole === 'admin') $upd['role'] = 'admin';
            $usersCol->updateOne(['_id' => $user['_id']], ['$set' => $upd]);
        }
        audit(['email' => $email], 'GITHUB_LOGIN', $gu['login'] ?? $email);
        session_regenerate_id(true);
        $_SESSION['user'] = ['id' => (string)$user['_id'], 'email' => $user['email'], 'role' => $user['role']];
        header('Location: /?gh_logged_in=1'); exit;
    }

    // ============ EMAIL + PASSWORD ============
    if ($path === '/api/login' && $method === 'POST') {
        require_same_origin();
        $b = read_body();
        $email = strtolower(trim($b['email'] ?? ''));
        $password = (string)($b['password'] ?? '');
        if (!valid_email($email) || strlen($password) < 1 || strlen($password) > 200) {
            json_out(['success' => false, 'message' => 'Enter a valid email and password.'], 400);
        }
        $isAdminEmail = $ADMIN_EMAIL && $email === $ADMIN_EMAIL;
        $user = $usersCol->findOne(['email' => $email]);
        if (!$user) {
            $ins = $usersCol->insertOne([
                'email' => $email,
                'passwordHash' => password_hash($password, PASSWORD_BCRYPT),
                'role' => $isAdminEmail ? 'admin' : 'customer',
                'appLimit' => $isAdminEmail ? 100 : 1,
                'active' => true,
                'githubId' => '', 'githubUsername' => '', 'githubAvatar' => '',
                'githubAccessToken' => '',
                'createdAt' => new UTCDateTime()
            ]);
            $user = $usersCol->findOne(['_id' => $ins->getInsertedId()]);
        } else {
            if (empty($user['active'])) json_out(['success' => false, 'message' => 'Account disabled by admin.'], 403);
            if (!password_verify($password, $user['passwordHash'] ?? '')) {
                json_out(['success' => false, 'message' => 'Incorrect password. Or sign in with GitHub.'], 401);
            }
            $upd = [];
            if (($user['role'] ?? '') === 'user') $upd['role'] = 'customer';
            if ($isAdminEmail) $upd['role'] = 'admin';
            if ($upd) $usersCol->updateOne(['_id' => $user['_id']], ['$set' => $upd]);
        }
        session_regenerate_id(true);
        $_SESSION['user'] = ['id' => (string)$user['_id'], 'email' => $user['email'], 'role' => $user['role']];
        json_out(['success' => true, 'user' => $_SESSION['user']]);
    }

    if ($path === '/api/logout' && $method === 'POST') {
        require_auth(); require_same_origin();
        session_destroy();
        json_out(['success' => true]);
    }

    if ($path === '/api/me' && $method === 'GET') {
        $s = require_auth();
        $user = $usersCol->findOne(['_id' => new ObjectId($s['id'])]);
        if (!$user || empty($user['active'])) json_out(['success' => false, 'message' => 'Account disabled.'], 401);
        $apps = [];
        foreach ($appsCol->find(['owner' => $user['_id']], ['sort' => ['createdAt' => -1]]) as $a) $apps[] = $a;
        $outApps = array_map(fn($a) => [
            'appName' => $a['herokuAppName'],
            'assignedEmail' => $a['assignedEmail'],
            'githubRepo' => $a['githubRepo'] ?? '',
            'autoDeploy' => !empty($a['autoDeploy']),
            'createdAt' => isset($a['createdAt']) ? $a['createdAt']->toDateTime()->format('c') : null,
            'lastDeployAt' => isset($a['lastDeployAt']) ? $a['lastDeployAt']->toDateTime()->format('c') : null,
        ], $apps);
        json_out([
            'success' => true,
            'user' => [
                'id' => (string)$user['_id'],
                'email' => $user['email'],
                'role' => $user['role'],
                'appLimit' => $user['appLimit'] ?? 1,
                'usedApps' => count($apps),
                'remainingSlots' => max(0, ($user['appLimit'] ?? 1) - count($apps)),
                'githubConnected' => !empty($user['githubAccessToken']),
                'githubUsername' => $user['githubUsername'] ?? '',
                'githubAvatar' => $user['githubAvatar'] ?? ''
            ],
            'apps' => $outApps
        ]);
    }

    // ============ GITHUB CONNECT (LOGGED IN) ============
    if ($path === '/api/github/connect' && $method === 'GET') {
        require_auth();
        $state = bin2hex(random_bytes(20));
        $_SESSION['ghOauthState'] = $state;
        $_SESSION['ghReturnApp'] = valid_app_name($_GET['app'] ?? '') ? $_GET['app'] : '';
        $params = http_build_query([
            'client_id' => $GITHUB_CLIENT_ID,
            'redirect_uri' => base_url() . '/api/github/callback',
            'scope' => 'repo read:user user:email',
            'state' => $state
        ]);
        header('Location: https://github.com/login/oauth/authorize?' . $params); exit;
    }

    if ($path === '/api/github/callback' && $method === 'GET') {
        $s = require_auth();
        $code = $_GET['code'] ?? '';
        $state = $_GET['state'] ?? '';
        $expected = $_SESSION['ghOauthState'] ?? '';
        $returnApp = $_SESSION['ghReturnApp'] ?? '';
        unset($_SESSION['ghOauthState'], $_SESSION['ghReturnApp']);
        if (!$code || !$state || $state !== $expected) { header('Location: /?gh_error=invalid_state'); exit; }
        $token = gh_exchange_code($code);
        if (!$token) { header('Location: /?gh_error=token_failed'); exit; }
        $gu = gh_user($token) ?? [];
        $usersCol->updateOne(['_id' => new ObjectId($s['id'])], ['$set' => [
            'githubId' => (string)($gu['id'] ?? ''),
            'githubAccessToken' => $token,
            'githubUsername' => $gu['login'] ?? '',
            'githubAvatar' => $gu['avatar_url'] ?? '',
            'githubConnectedAt' => new UTCDateTime()
        ]]);
        audit($s, 'GITHUB_OAUTH_CONNECTED', $gu['login'] ?? 'github');
        $q = $returnApp ? '?gh_connected=1&app=' . urlencode($returnApp) : '?gh_connected=1';
        header('Location: /' . $q); exit;
    }

    if ($path === '/api/github/disconnect' && $method === 'POST') {
        $s = require_auth(); require_same_origin();
        $usersCol->updateOne(['_id' => new ObjectId($s['id'])], ['$set' => [
            'githubAccessToken' => '', 'githubUsername' => '', 'githubAvatar' => ''
        ]]);
        audit($s, 'GITHUB_DISCONNECTED', $s['email']);
        json_out(['success' => true]);
    }

    if ($path === '/api/github/repos' && $method === 'GET') {
        $s = require_auth();
        $user = $usersCol->findOne(['_id' => new ObjectId($s['id'])]);
        if (empty($user['githubAccessToken'])) json_out(['success' => false, 'message' => 'Click Connect GitHub first.'], 400);
        $r = http_req('GET', 'https://api.github.com/user/repos?per_page=100&sort=updated&affiliation=owner,collaborator,organization_member', [
            'headers' => gh_headers($user['githubAccessToken']), 'timeout' => 20
        ]);
        if ($r['status'] >= 300) json_out(['success' => false, 'message' => 'Could not fetch repositories from GitHub.'], $r['status']);
        $repos = is_array($r['json']) ? $r['json'] : [];
        json_out(['success' => true, 'username' => $user['githubUsername'] ?? '', 'repos' => array_map(fn($rr) => [
            'id' => $rr['id'] ?? null, 'name' => $rr['name'] ?? '', 'full_name' => $rr['full_name'] ?? '',
            'default_branch' => $rr['default_branch'] ?? 'main', 'private' => !empty($rr['private']),
            'updated_at' => $rr['updated_at'] ?? null
        ], $repos)]);
    }

    // ============ UPLOAD FILES TO GITHUB REPO ============
    if (preg_match('#^/api/apps/([^/]+)/github/upload$#', $path, $m) && $method === 'POST') {
        $s = require_auth(); require_same_origin();
        $appName = strtolower($m[1]);
        if (!valid_app_name($appName)) json_out(['success' => false, 'message' => 'Invalid app name.'], 400);
        $record = $appsCol->findOne(['herokuAppName' => $appName]);
        if (!$record) json_out(['success' => false, 'message' => 'App not found.'], 404);
        if ($s['role'] !== 'admin' && (string)$record['owner'] !== $s['id']) json_out(['success' => false, 'message' => 'Not your app.'], 403);

        $b = read_body();
        $repo = trim((string)($b['repo'] ?? $record['githubRepo'] ?? ''));
        $branch = trim((string)($b['branch'] ?? $record['githubBranch'] ?? 'main')) ?: 'main';
        $deployAfter = !empty($b['deployAfter']);
        $files = $b['files'] ?? [];
        if (!preg_match('#^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$#', $repo)) json_out(['success' => false, 'message' => 'Select a repository first.'], 400);
        if (!is_array($files) || !$files) json_out(['success' => false, 'message' => 'Select at least one file.'], 400);

        $owner = $usersCol->findOne(['_id' => $record['owner']]);
        $token = $owner['githubAccessToken'] ?? '';
        if (!$token) json_out(['success' => false, 'message' => 'Connect your GitHub account first.'], 400);

        $uploaded = [];
        foreach ($files as $file) {
            $cleanPath = trim(preg_replace('/\.\./', '', ltrim((string)($file['path'] ?? ''), '/')));
            if (!$cleanPath) continue;
            $sha = null;
            $existing = http_req('GET', "https://api.github.com/repos/{$repo}/contents/" . rawurlencode($cleanPath) . '?ref=' . rawurlencode($branch), [
                'headers' => gh_headers($token), 'timeout' => 15
            ]);
            if ($existing['status'] < 300 && !empty($existing['json']['sha'])) $sha = $existing['json']['sha'];
            $body = [
                'message' => "Upload {$cleanPath} via SASIYA HOST V2",
                'content' => base64_encode(base64_decode($file['contentBase64'] ?? '')),
                'branch' => $branch
            ];
            if ($sha) $body['sha'] = $sha;
            $r = http_req('PUT', "https://api.github.com/repos/{$repo}/contents/" . rawurlencode($cleanPath), [
                'headers' => array_merge(gh_headers($token), ['Content-Type: application/json']),
                'body' => json_encode($body), 'timeout' => 20
            ]);
            if ($r['status'] >= 300) json_out(['success' => false, 'message' => "Failed to upload {$cleanPath} ({$r['status']})"], 500);
            $uploaded[] = $cleanPath;
        }
        if (!$uploaded) json_out(['success' => false, 'message' => 'No valid files.'], 400);

        $appsCol->updateOne(['_id' => $record['_id']], ['$set' => ['githubRepo' => $repo, 'githubBranch' => $branch]]);
        $record['githubRepo'] = $repo; $record['githubBranch'] = $branch;
        audit($s, 'UPLOAD_GITHUB_FILES', $appName, "{$repo}#{$branch} ({$uploadedcount} files)");

        $build = null;
        if ($deployAfter) $build = deploy_to_heroku($herokuReq, $record, $token, $s['email']);

        json_out([
            'success' => true, 'uploadedCount' => count($uploaded), 'files' => $uploaded,
            'deployed' => (bool)$build, 'buildId' => $build['id'] ?? null
        ]);
    }

    // ============ CREATE APP (user) ============
    if ($path === '/api/apps' && $method === 'POST') {
        $s = require_auth(); require_same_origin();
        $b = read_body();
        $name = strtolower(trim($b['name'] ?? ''));
        $region = ($b['region'] ?? 'us') === 'eu' ? 'eu' : 'us';
        if (!valid_app_name($name)) json_out(['success' => false, 'message' => 'App name must be 3–30 lowercase letters, numbers, or dashes.'], 400);
        $user = $usersCol->findOne(['_id' => new ObjectId($s['id'])]);
        if (!$user || empty($user['active'])) json_out(['success' => false, 'message' => 'Account disabled.'], 401);
        $count = $appsCol->countDocuments(['owner' => $user['_id']]);
        if ($user['role'] !== 'admin' && $count >= ($user['appLimit'] ?? 1)) {
            json_out(['success' => false, 'message' => "App limit reached ({$count}/{$user['appLimit']})."], 409);
        }
        if ($appsCol->countDocuments(['herokuAppName' => $name]) > 0) json_out(['success' => false, 'message' => 'App name already registered.'], 409);
        $data = $herokuReq('POST', '/apps', ['name' => $name, 'region' => $region]);
        $appsCol->insertOne([
            'herokuAppId' => $data['id'],
            'herokuAppName' => $data['name'],
            'owner' => $user['_id'],
            'assignedEmail' => $user['email'],
            'githubRepo' => '', 'githubBranch' => 'main', 'autoDeploy' => false,
            'lastCommitSha' => '', 'createdAt' => new UTCDateTime()
        ]);
        audit($s, 'USER_CREATE_APP', $data['name'], 'limit=' . ($count + 1) . '/' . $user['appLimit']);
        json_out(['success' => true, 'app' => ['appName' => $data['name'], 'webUrl' => $data['web_url']]], 201);
    }

    // ============ ADMIN — USERS ============
    if ($path === '/api/admin/users' && $method === 'POST') {
        $s = require_admin(); require_same_origin();
        $b = read_body();
        $email = strtolower(trim($b['email'] ?? ''));
        $password = (string)($b['password'] ?? '');
        $appLimit = (int)($b['appLimit'] ?? 1);
        if (!valid_email($email)) json_out(['success' => false, 'message' => 'Invalid email.'], 400);
        if (strlen($password) < 1 || strlen($password) > 200) json_out(['success' => false, 'message' => 'Password required.'], 400);
        if ($appLimit < 0 || $appLimit > 100) json_out(['success' => false, 'message' => 'App limit must be 0–100.'], 400);
        if ($usersCol->countDocuments(['email' => $email]) > 0) json_out(['success' => false, 'message' => 'Email already exists.'], 409);
        $ins = $usersCol->insertOne([
            'email' => $email, 'passwordHash' => password_hash($password, PASSWORD_BCRYPT),
            'appLimit' => $appLimit, 'role' => 'customer', 'active' => true,
            'githubId' => '', 'githubUsername' => '', 'githubAvatar' => '', 'githubAccessToken' => '',
            'createdAt' => new UTCDateTime()
        ]);
        audit($s, 'CREATE_CUSTOMER', $email, "appLimit={$appLimit}");
        json_out(['success' => true, 'user' => ['id' => (string)$ins->getInsertedId(), 'email' => $email, 'appLimit' => $appLimit]], 201);
    }

    if ($path === '/api/admin/users' && $method === 'GET') {
        require_admin();
        $list = [];
        $counts = [];
        foreach ($appsCol->aggregate([['$group' => ['_id' => '$owner', 'count' => ['$sum' => 1]]]]) as $g) $counts[(string)$g['_id']] = $g['count'];
        foreach ($usersCol->find(['role' => ['$ne' => 'admin']], ['sort' => ['createdAt' => -1]]) as $u) {
            $list[] = [
                'id' => (string)$u['_id'],
                'email' => $u['email'],
                'githubUsername' => $u['githubUsername'] ?? '',
                'appLimit' => $u['appLimit'] ?? 1,
                'appCount' => $counts[(string)$u['_id']] ?? 0,
                'active' => !empty($u['active']),
                'createdAt' => isset($u['createdAt']) ? $u['createdAt']->toDateTime()->format('c') : null
            ];
        }
        json_out(['success' => true, 'users' => $list]);
    }

    if (preg_match('#^/api/admin/users/([^/]+)$#', $path, $m) && $method === 'PATCH') {
        $s = require_admin(); require_same_origin();
        $b = read_body();
        $upd = [];
        if (isset($b['appLimit'])) {
            $n = (int)$b['appLimit'];
            if ($n < 0 || $n > 100) json_out(['success' => false, 'message' => 'App limit must be 0–100.'], 400);
            $upd['appLimit'] = $n;
        }
        if (isset($b['active'])) $upd['active'] = (bool)$b['active'];
        $r = $usersCol->findOneAndUpdate(
            ['_id' => new ObjectId($m[1]), 'role' => ['$ne' => 'admin']],
            ['$set' => $upd], ['returnDocument' => MongoDB\Operation\FindOneAndUpdate::RETURN_DOCUMENT_AFTER]
        );
        if (!$r) json_out(['success' => false, 'message' => 'Customer not found.'], 404);
        audit($s, 'UPDATE_CUSTOMER', $r['email'], json_encode(array_keys($upd)));
        json_out(['success' => true, 'user' => ['email' => $r['email'], 'appLimit' => $r['appLimit'], 'active' => !empty($r['active'])]]);
    }

    // ============ ADMIN — APPS ============
    if ($path === '/api/admin/apps' && $method === 'POST') {
        $s = require_admin(); require_same_origin();
        $b = read_body();
        $email = strtolower(trim($b['email'] ?? ''));
        $name = strtolower(trim($b['name'] ?? ''));
        $region = in_array($b['region'] ?? 'us', ['us', 'eu'], true) ? $b['region'] : 'us';
        if (!valid_email($email) || !valid_app_name($name)) json_out(['success' => false, 'message' => 'Check email and app name.'], 400);
        $owner = $usersCol->findOne(['email' => $email, 'active' => true]);
        if (!$owner) json_out(['success' => false, 'message' => 'Active account not found.'], 404);
        $count = $appsCol->countDocuments(['owner' => $owner['_id']]);
        if ($count >= ($owner['appLimit'] ?? 1)) json_out(['success' => false, 'message' => 'Customer has reached their app limit.'], 409);
        if ($appsCol->countDocuments(['herokuAppName' => $name]) > 0) json_out(['success' => false, 'message' => 'App already exists.'], 409);
        $data = $herokuReq('POST', '/apps', ['name' => $name, 'region' => $region]);
        $appsCol->insertOne([
            'herokuAppId' => $data['id'], 'herokuAppName' => $data['name'],
            'owner' => $owner['_id'], 'assignedEmail' => $owner['email'],
            'githubRepo' => '', 'githubBranch' => 'main', 'autoDeploy' => false,
            'lastCommitSha' => '', 'createdAt' => new UTCDateTime()
        ]);
        audit($s, 'CREATE_AND_ASSIGN_APP', $name, $email);
        json_out(['success' => true, 'app' => ['appName' => $data['name'], 'assignedEmail' => $email, 'webUrl' => $data['web_url']]], 201);
    }

    if ($path === '/api/admin/apps' && $method === 'GET') {
        require_admin();
        $list = [];
        foreach ($appsCol->find([], ['sort' => ['createdAt' => -1]]) as $a) {
            $owner = $usersCol->findOne(['_id' => $a['owner']], ['projection' => ['email' => 1]]);
            $list[] = [
                'appName' => $a['herokuAppName'],
                'assignedEmail' => $owner['email'] ?? $a['assignedEmail'],
                'githubRepo' => $a['githubRepo'] ?? '',
                'autoDeploy' => !empty($a['autoDeploy']),
                'createdAt' => isset($a['createdAt']) ? $a['createdAt']->toDateTime()->format('c') : null,
                'lastDeployAt' => isset($a['lastDeployAt']) ? $a['lastDeployAt']->toDateTime()->format('c') : null
            ];
        }
        json_out(['success' => true, 'apps' => $list]);
    }

    if (preg_match('#^/api/admin/apps/([^/]+)$#', $path, $m) && $method === 'DELETE') {
        $s = require_admin(); require_same_origin();
        $name = strtolower(trim($m[1]));
        $rec = $appsCol->findOne(['herokuAppName' => $name]);
        if (!$rec) json_out(['success' => false, 'message' => 'App not found.'], 404);
        $herokuReq('DELETE', '/apps/' . rawurlencode($rec['herokuAppName']));
        $appsCol->deleteOne(['_id' => $rec['_id']]);
        audit($s, 'DELETE_APP', $rec['herokuAppName'], $rec['assignedEmail']);
        json_out(['success' => true]);
    }

    // ============ APP DETAIL ============
    if (preg_match('#^/api/apps/([^/]+)$#', $path, $m) && $method === 'GET') {
        $s = require_auth();
        $appName = strtolower($m[1]);
        if (!valid_app_name($appName)) json_out(['success' => false, 'message' => 'Invalid app name.'], 400);
        $rec = $appsCol->findOne(['herokuAppName' => $appName]);
        if (!$rec) json_out(['success' => false, 'message' => 'App not found.'], 404);
        if ($s['role'] !== 'admin' && (string)$rec['owner'] !== $s['id']) json_out(['success' => false, 'message' => 'Not your app.'], 403);

        $appEnc = rawurlencode($rec['herokuAppName']);
        try { $appData = $herokuReq('GET', "/apps/{$appEnc}"); } catch (Throwable $e) { json_out(['success' => false, 'message' => $e->getMessage()], $e->getCode() ?: 500); }
        try { $formations = $herokuReq('GET', "/apps/{$appEnc}/formation"); } catch (Throwable) { $formations = []; }
        try { $dynos = $herokuReq('GET', "/apps/{$appEnc}/dynos"); } catch (Throwable) { $dynos = []; }
        try { $acm = $herokuReq('GET', "/apps/{$appEnc}/acm"); } catch (Throwable) { $acm = null; }

        $owner = $usersCol->findOne(['_id' => $rec['owner']]);
        $primarySize = $formations[0]['size'] ?? $dynos[0]['size'] ?? 'eco';
        $procs = [];
        foreach ($formations as $f) {
            $active = null;
            foreach ($dynos as $d) if (($d['type'] ?? '') === ($f['type'] ?? '')) { $active = $d; break; }
            $procs[] = [
                'type' => $f['type'] ?? '',
                'quantity' => $f['quantity'] ?? 0,
                'size' => $f['size'] ?? '',
                'ram' => get_dyno_ram($f['size'] ?? ''),
                'command' => $f['command'] ?? '',
                'state' => $active['state'] ?? (($f['quantity'] ?? 0) > 0 ? 'starting' : 'off')
            ];
        }
        json_out([
            'success' => true,
            'app' => [
                'name' => $appData['name'] ?? $rec['herokuAppName'],
                'state' => $appData['state'] ?? '',
                'webUrl' => $appData['web_url'] ?? '',
                'defaultDns' => ($appData['name'] ?? $rec['herokuAppName']) . '.herokuapp.com',
                'region' => $appData['region']['name'] ?? $appData['region'] ?? '',
                'stack' => $appData['stack']['name'] ?? 'heroku-22',
                'createdAt' => $appData['created_at'] ?? null,
                'lastDeployAt' => isset($rec['lastDeployAt']) ? $rec['lastDeployAt']->toDateTime()->format('c') : null,
                'dynoSize' => $primarySize,
                'ram' => get_dyno_ram($primarySize),
                'dynoCount' => count($dynos),
                'processes' => $procs,
                'acmEnabled' => !empty($acm['acm']),
                'acmStatus' => $acm['status'] ?? 'automatic-herokuapp',
                'github' => [
                    'connected' => !empty($owner['githubAccessToken']),
                    'username' => $owner['githubUsername'] ?? '',
                    'avatar' => $owner['githubAvatar'] ?? '',
                    'repo' => $rec['githubRepo'] ?? '',
                    'branch' => $rec['githubBranch'] ?? 'main',
                    'autoDeploy' => !empty($rec['autoDeploy'])
                ]
            ]
        ]);
    }

    if (preg_match('#^/api/apps/([^/]+)/restart$#', $path, $m) && $method === 'POST') {
        $s = require_auth(); require_same_origin();
        $appName = strtolower($m[1]);
        $rec = $appsCol->findOne(['herokuAppName' => $appName]);
        if (!$rec) json_out(['success' => false, 'message' => 'App not found.'], 404);
        if ($s['role'] !== 'admin' && (string)$rec['owner'] !== $s['id']) json_out(['success' => false, 'message' => 'Not your app.'], 403);
        $herokuReq('DELETE', '/apps/' . rawurlencode($appName) . '/dynos');
        audit($s, 'RESTART_DYNOS', $appName);
        json_out(['success' => true, 'message' => 'All dynos restarted.']);
    }

    if (preg_match('#^/api/apps/([^/]+)/github/select$#', $path, $m) && $method === 'POST') {
        $s = require_auth(); require_same_origin();
        $appName = strtolower($m[1]);
        $rec = $appsCol->findOne(['herokuAppName' => $appName]);
        if (!$rec) json_out(['success' => false, 'message' => 'App not found.'], 404);
        if ($s['role'] !== 'admin' && (string)$rec['owner'] !== $s['id']) json_out(['success' => false, 'message' => 'Not your app.'], 403);
        $b = read_body();
        $repo = trim($b['repo'] ?? '');
        $branch = trim($b['branch'] ?? 'main') ?: 'main';
        $auto = !empty($b['autoDeploy']);
        if (!preg_match('#^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$#', $repo)) json_out(['success' => false, 'message' => 'Select a repository first.'], 400);
        $appsCol->updateOne(['_id' => $rec['_id']], ['$set' => ['githubRepo' => $repo, 'githubBranch' => $branch, 'autoDeploy' => $auto]]);
        audit($s, 'SELECT_GITHUB_REPO', $appName, "{$repo}#{$branch} autoDeploy={$auto}");
        json_out(['success' => true, 'github' => ['repo' => $repo, 'branch' => $branch, 'autoDeploy' => $auto]]);
    }

    if (preg_match('#^/api/apps/([^/]+)/github/deploy$#', $path, $m) && $method === 'POST') {
        $s = require_auth(); require_same_origin();
        $appName = strtolower($m[1]);
        $rec = $appsCol->findOne(['herokuAppName' => $appName]);
        if (!$rec) json_out(['success' => false, 'message' => 'App not found.'], 404);
        if ($s['role'] !== 'admin' && (string)$rec['owner'] !== $s['id']) json_out(['success' => false, 'message' => 'Not your app.'], 403);
        $b = read_body();
        if (!empty($b['repo'])) $rec['githubRepo'] = trim($b['repo']);
        if (!empty($b['branch'])) $rec['githubBranch'] = trim($b['branch']) ?: 'main';
        if (isset($b['autoDeploy'])) $rec['autoDeploy'] = (bool)$b['autoDeploy'];
        $appsCol->updateOne(['_id' => $rec['_id']], ['$set' => [
            'githubRepo' => $rec['githubRepo'], 'githubBranch' => $rec['githubBranch'], 'autoDeploy' => !empty($rec['autoDeploy'])
        ]]);
        $owner = $usersCol->findOne(['_id' => $rec['owner']]);
        $build = deploy_to_heroku($herokuReq, $rec, $owner['githubAccessToken'] ?? '', $s['email']);
        json_out([
            'success' => true,
            'message' => "Deployed {$rec['githubRepo']} ({$rec['githubBranch']}) to Heroku.",
            'buildId' => $build['id'] ?? null, 'status' => $build['status'] ?? null
        ], 202);
    }

    // ============ DOMAINS ============
    if (preg_match('#^/api/apps/([^/]+)/domains$#', $path, $m) && $method === 'GET') {
        $s = require_auth();
        $appName = strtolower($m[1]);
        $rec = $appsCol->findOne(['herokuAppName' => $appName]);
        if (!$rec) json_out(['success' => false, 'message' => 'App not found.'], 404);
        if ($s['role'] !== 'admin' && (string)$rec['owner'] !== $s['id']) json_out(['success' => false, 'message' => 'Not your app.'], 403);
        $data = $herokuReq('GET', '/apps/' . rawurlencode($appName) . '/domains');
        json_out(['success' => true, 'domains' => array_map(fn($d) => [
            'id' => $d['id'] ?? null, 'hostname' => $d['hostname'] ?? '',
            'kind' => $d['kind'] ?? '', 'cname' => $d['cname'] ?? "{$appName}.herokuapp.com",
            'status' => $d['status'] ?? 'active'
        ], is_array($data) ? $data : [])]);
    }

    if (preg_match('#^/api/apps/([^/]+)/domains$#', $path, $m) && $method === 'POST') {
        $s = require_auth(); require_same_origin();
        $appName = strtolower($m[1]);
        $rec = $appsCol->findOne(['herokuAppName' => $appName]);
        if (!$rec) json_out(['success' => false, 'message' => 'App not found.'], 404);
        if ($s['role'] !== 'admin' && (string)$rec['owner'] !== $s['id']) json_out(['success' => false, 'message' => 'Not your app.'], 403);
        $b = read_body();
        $hostname = strtolower(trim($b['hostname'] ?? ''));
        if (!preg_match('/^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+$/', $hostname)) {
            json_out(['success' => false, 'message' => 'Enter a valid domain.'], 400);
        }
        $data = $herokuReq('POST', '/apps/' . rawurlencode($appName) . '/domains', ['hostname' => $hostname, 'sni_endpoint' => null]);
        audit($s, 'ADD_DOMAIN', $appName, "{$hostname} -> " . ($data['cname'] ?? ''));
        json_out(['success' => true, 'domain' => ['id' => $data['id'] ?? null, 'hostname' => $data['hostname'] ?? '', 'cname' => $data['cname'] ?? '']], 201);
    }

    // ============ CONFIG VARS ============
    if (preg_match('#^/api/apps/([^/]+)/config-vars$#', $path, $m) && $method === 'GET') {
        $s = require_auth();
        $appName = strtolower($m[1]);
        $rec = $appsCol->findOne(['herokuAppName' => $appName]);
        if (!$rec) json_out(['success' => false, 'message' => 'App not found.'], 404);
        if ($s['role'] !== 'admin' && (string)$rec['owner'] !== $s['id']) json_out(['success' => false, 'message' => 'Not your app.'], 403);
        $data = $herokuReq('GET', '/apps/' . rawurlencode($appName) . '/config-vars');
        json_out(['success' => true, 'configVars' => $data ?: new stdClass()]);
    }

    if (preg_match('#^/api/apps/([^/]+)/config-vars$#', $path, $m) && $method === 'PATCH') {
        $s = require_auth(); require_same_origin();
        $appName = strtolower($m[1]);
        $rec = $appsCol->findOne(['herokuAppName' => $appName]);
        if (!$rec) json_out(['success' => false, 'message' => 'App not found.'], 404);
        if ($s['role'] !== 'admin' && (string)$rec['owner'] !== $s['id']) json_out(['success' => false, 'message' => 'Not your app.'], 403);
        $b = read_body();
        $vars = $b['configVars'] ?? null;
        if (!is_array($vars)) json_out(['success' => false, 'message' => 'configVars object is required.'], 400);
        $clean = [];
        foreach ($vars as $k => $v) {
            $key = trim((string)$k);
            if (preg_match('/^[A-Z0-9_]+$/i', $key)) $clean[$key] = $v === null ? null : (string)$v;
        }
        $data = $herokuReq('PATCH', '/apps/' . rawurlencode($appName) . '/config-vars', $clean);
        audit($s, 'UPDATE_CONFIG_VARS', $appName, implode(',', array_keys($clean)));
        json_out(['success' => true, 'configVars' => $data ?: new stdClass()]);
    }

    // ============ SSL ============
    if (preg_match('#^/api/apps/([^/]+)/ssl$#', $path, $m) && $method === 'GET') {
        $s = require_auth();
        $appName = strtolower($m[1]);
        $rec = $appsCol->findOne(['herokuAppName' => $appName]);
        if (!$rec) json_out(['success' => false, 'message' => 'App not found.'], 404);
        if ($s['role'] !== 'admin' && (string)$rec['owner'] !== $s['id']) json_out(['success' => false, 'message' => 'Not your app.'], 403);
        $data = $herokuReq('GET', '/apps/' . rawurlencode($appName) . '/sni-endpoints');
        json_out(['success' => true, 'endpoints' => array_map(fn($e) => [
            'id' => $e['id'] ?? null, 'name' => $e['name'] ?? '',
            'cname' => $e['cname'] ?? '', 'domains' => $e['domains'] ?? [],
            'expiresAt' => $e['ssl_cert']['expires_at'] ?? null
        ], is_array($data) ? $data : [])]);
    }

    if (preg_match('#^/api/apps/([^/]+)/ssl$#', $path, $m) && $method === 'POST') {
        $s = require_auth(); require_same_origin();
        $appName = strtolower($m[1]);
        $rec = $appsCol->findOne(['herokuAppName' => $appName]);
        if (!$rec) json_out(['success' => false, 'message' => 'App not found.'], 404);
        if ($s['role'] !== 'admin' && (string)$rec['owner'] !== $s['id']) json_out(['success' => false, 'message' => 'Not your app.'], 403);
        $b = read_body();
        $chain = trim($b['certificateChain'] ?? '');
        $key = trim($b['privateKey'] ?? '');
        if (!$chain || !$key) json_out(['success' => false, 'message' => 'Both certificateChain and privateKey are required.'], 400);
        $data = $herokuReq('POST', '/apps/' . rawurlencode($appName) . '/sni-endpoints', [
            'certificate_chain' => $chain, 'private_key' => $key
        ]);
        audit($s, 'ADD_SSL_CERT', $appName, $data['cname'] ?? $data['id'] ?? '');
        json_out(['success' => true, 'endpoint' => [
            'id' => $data['id'] ?? null, 'cname' => $data['cname'] ?? '',
            'expiresAt' => $data['ssl_cert']['expires_at'] ?? null
        ]], 201);
    }

    // ============ LOGS ============
    if (preg_match('#^/api/apps/([^/]+)/logs$#', $path, $m) && $method === 'GET') {
        $s = require_auth();
        $appName = strtolower($m[1]);
        $rec = $appsCol->findOne(['herokuAppName' => $appName]);
        if (!$rec) json_out(['success' => false, 'message' => 'App not found.'], 404);
        if ($s['role'] !== 'admin' && (string)$rec['owner'] !== $s['id']) json_out(['success' => false, 'message' => 'Not your app.'], 403);
        $lines = min(max((int)($_GET['lines'] ?? 150), 10), 200);
        $data = $herokuReq('POST', '/apps/' . rawurlencode($appName) . '/log-sessions', ['lines' => $lines, 'tail' => false]);
        $logUrl = $data['logplex_url'] ?? '';
        $u = parse_url($logUrl);
        if (($u['scheme'] ?? '') !== 'https' || !str_ends_with($u['host'] ?? '', 'heroku.com')) {
            json_out(['success' => false, 'message' => 'Unexpected Heroku log URL.'], 502);
        }
        $r = http_req('GET', $logUrl, ['timeout' => 20]);
        if ($r['status'] >= 300) json_out(['success' => false, 'message' => 'Log stream returned ' . $r['status']], 502);
        $raw = substr($r['body'], -100000);
        $entries = format_log_lines($raw);
        $joined = implode("\n", array_map(fn($e) => '[' . $e['source'] . '] ' . ($e['timestamp'] ? $e['timestamp'] . ' ' : '') . $e['message'], $entries));
        json_out(['success' => true, 'entries' => $entries, 'logs' => $joined]);
    }

    // ============ BUILD STATUS ============
    if (preg_match('#^/api/apps/([^/]+)/builds/([^/]+)$#', $path, $m) && $method === 'GET') {
        $s = require_auth();
        $appName = strtolower($m[1]); $buildId = $m[2];
        $rec = $appsCol->findOne(['herokuAppName' => $appName]);
        if (!$rec) json_out(['success' => false, 'message' => 'App not found.'], 404);
        if ($s['role'] !== 'admin' && (string)$rec['owner'] !== $s['id']) json_out(['success' => false, 'message' => 'Not your app.'], 403);
        $data = $herokuReq('GET', '/apps/' . rawurlencode($appName) . '/builds/' . rawurlencode($buildId));
        $output = '';
        if (!empty($data['output_stream_url'])) {
            $u = parse_url($data['output_stream_url']);
            if (($u['scheme'] ?? '') === 'https' && str_ends_with($u['host'] ?? '', 'heroku.com')) {
                $r = http_req('GET', $data['output_stream_url'], ['timeout' => 15]);
                if ($r['status'] < 300) $output = substr($r['body'], -60000);
            }
        }
        json_out(['success' => true, 'status' => $data['status'] ?? '', 'output' => $output]);
    }

    // ============ ADMIN AUDIT ============
    if ($path === '/api/admin/audit' && $method === 'GET') {
        require_admin();
        $out = [];
        foreach ($auditCol->find([], ['sort' => ['createdAt' => -1], 'limit' => 100]) as $log) {
            $out[] = [
                'actorEmail' => $log['actorEmail'] ?? '', 'action' => $log['action'] ?? '',
                'target' => $log['target'] ?? '', 'detail' => $log['detail'] ?? '',
                'createdAt' => isset($log['createdAt']) ? $log['createdAt']->toDateTime()->format('c') : null
            ];
        }
        json_out(['success' => true, 'logs' => $out]);
    }

    json_out(['success' => false, 'message' => 'Not found.'], 404);
} catch (Throwable $e) {
    $status = ($e->getCode() >= 400 && $e->getCode() < 600) ? $e->getCode() : 500;
    json_out(['success' => false, 'message' => $e->getMessage() ?: 'Internal server error.'], $status);
}
