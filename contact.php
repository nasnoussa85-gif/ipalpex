<?php
// Form endpoint of the static IPALPEX site (hidden anti-spam field, authenticated SMTP).
// Settings: ipalpex-smtp-config.php, looked up first OUTSIDE the web root, then next to this file.
header('Content-Type: application/json; charset=utf-8');

function respond($code, $payload) { http_response_code($code); echo json_encode($payload); exit; }

if ($_SERVER['REQUEST_METHOD'] !== 'POST') respond(405, ['error' => 'Méthode non autorisée']);
if (!empty($_POST['website'])) respond(200, ['ok' => true]); // anti-spam field

function clean($v, $max) {
  $v = is_string($v) ? trim($v) : '';
  return mb_substr(str_replace(["\r", "\0"], '', $v), 0, $max);
}
function field($key, $max = 160) { return trim(preg_replace('/\s+/', ' ', clean($_POST[$key] ?? '', $max))); }

$name    = field('name', 120);
$email   = field('email');
$phone   = field('phone', 40);
$subject = field('subject', 200);
$message = clean($_POST['message'] ?? '', 5000);

if ($name === '' || $subject === '' || $message === '' || !filter_var($email, FILTER_VALIDATE_EMAIL)) {
  respond(422, ['error' => 'Veuillez remplir tous les champs obligatoires (*) avec une adresse e-mail valide.']);
}
$body = "Nouveau message depuis le site IPALPEX\n\nNom : $name\nE-mail : $email\nTéléphone : " . ($phone !== '' ? $phone : '-') . "\nSujet : $subject\n\nMessage :\n$message\n";

$cfgFile = null;
foreach ([dirname(__DIR__) . '/ipalpex-smtp-config.php', __DIR__ . '/ipalpex-smtp-config.php'] as $c) {
  if (@is_file($c)) { $cfgFile = $c; break; }
}
$cfg = $cfgFile ? require $cfgFile : null;
if (!is_array($cfg) || empty($cfg['to']) || ($cfg['pass'] ?? '') === 'CHANGE_ME' || in_array('CHANGE_ME', (array) $cfg['to'], true)) {
  error_log('[contact] ipalpex-smtp-config.php missing or incomplete');
  respond(500, ['error' => 'Le formulaire n’est pas encore configuré, écrivez-nous à info@ipalpex.com.']);
}

try {
  smtp_send($cfg, $cfg['to'], "[Site IPALPEX] $subject", $body, $email, $name);
  respond(200, ['ok' => true]);
} catch (Throwable $e) {
  error_log('[contact] SMTP error: ' . $e->getMessage());
  respond(500, ['error' => 'L’envoi a échoué, écrivez-nous à info@ipalpex.com.']);
}

/** Minimal SMTP client: STARTTLS/SSL/plain + AUTH LOGIN, UTF-8 text message with attachments. */
function smtp_send(array $cfg, $to, $subject, $body, $replyTo, $replyName, array $attachments = []) {
  $verify = !array_key_exists('verify_tls', $cfg) || $cfg['verify_tls'];
  $ctx = stream_context_create(['ssl' => ['verify_peer' => $verify, 'verify_peer_name' => $verify]]);
  $scheme = ($cfg['secure'] ?? '') === 'ssl' ? 'ssl' : 'tcp';
  $fp = @stream_socket_client("$scheme://{$cfg['host']}:{$cfg['port']}", $errno, $errstr, 15, STREAM_CLIENT_CONNECT, $ctx);
  if (!$fp) throw new RuntimeException("connect: $errstr");
  stream_set_timeout($fp, 60);

  $read = function () use ($fp) {
    $out = '';
    while (($line = fgets($fp, 515)) !== false) {
      $out .= $line;
      if (strlen($line) < 4 || $line[3] === ' ') break;
    }
    return $out;
  };
  $cmd = function ($line, $expect) use ($fp, $read) {
    if ($line !== null) fwrite($fp, $line . "\r\n");
    $resp = $read();
    if ((int) substr($resp, 0, 3) !== $expect) throw new RuntimeException('SMTP ' . trim($resp));
    return $resp;
  };

  $helo = parse_url('http://' . ($_SERVER['HTTP_HOST'] ?? 'localhost'), PHP_URL_HOST) ?: 'localhost';
  $cmd(null, 220);
  $cmd("EHLO $helo", 250);
  if (($cfg['secure'] ?? '') === 'tls') {
    $cmd('STARTTLS', 220);
    if (!stream_socket_enable_crypto($fp, true, STREAM_CRYPTO_METHOD_TLS_CLIENT)) throw new RuntimeException('STARTTLS failed');
    $cmd("EHLO $helo", 250);
  }
  if (!empty($cfg['user'])) {
    $cmd('AUTH LOGIN', 334);
    $cmd(base64_encode($cfg['user']), 334);
    $cmd(base64_encode($cfg['pass']), 235);
  }

  $cmd('MAIL FROM:<' . (!empty($cfg['user']) ? $cfg['user'] : $cfg['from']) . '>', 250);
  foreach ((array) $to as $rcpt) $cmd("RCPT TO:<$rcpt>", 250);
  $cmd('DATA', 354);

  $enc = function ($s) { return '=?UTF-8?B?' . base64_encode($s) . '?='; };
  $b64 = function ($s) { return rtrim(chunk_split(base64_encode($s), 76, "\r\n")); };
  $domain = substr(strrchr($cfg['from'], '@'), 1);
  $headers = [
    'Date: ' . date('r'),
    'From: ' . $enc($cfg['from_name'] ?? 'Site IPALPEX') . " <{$cfg['from']}>",
    'To: ' . implode(', ', array_map(function ($r) { return "<$r>"; }, (array) $to)),
    'Reply-To: ' . $enc($replyName) . " <$replyTo>",
    'Subject: ' . $enc($subject),
    'Message-ID: <' . bin2hex(random_bytes(12)) . "@$domain>",
    'MIME-Version: 1.0',
  ];
  // base64 lines never start with '.', so no dot-stuffing is needed
  if ($attachments) {
    $boundary = 'b_' . bin2hex(random_bytes(12));
    $headers[] = "Content-Type: multipart/mixed; boundary=\"$boundary\"";
    $content = "--$boundary\r\nContent-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: base64\r\n\r\n" . $b64($body) . "\r\n";
    foreach ($attachments as $a) {
      $content .= "--$boundary\r\nContent-Type: application/octet-stream; name=\"{$a['name']}\"\r\n"
        . "Content-Transfer-Encoding: base64\r\nContent-Disposition: attachment; filename=\"{$a['name']}\"\r\n\r\n" . $b64($a['data']) . "\r\n";
    }
    $content .= "--$boundary--";
  } else {
    $headers[] = 'Content-Type: text/plain; charset=UTF-8';
    $headers[] = 'Content-Transfer-Encoding: base64';
    $content = $b64($body);
  }
  $cmd(implode("\r\n", $headers) . "\r\n\r\n" . $content . "\r\n.", 250);
  $cmd('QUIT', 221);
  fclose($fp);
}
