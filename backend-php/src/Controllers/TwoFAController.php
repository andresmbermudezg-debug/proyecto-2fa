<?php
use RobThree\Auth\TwoFactorAuth;
use RobThree\Auth\Algorithm;

class TwoFAController {

    private TwoFactorAuth $tfa;

    public function __construct() {
        $this->tfa = new TwoFactorAuth(
            issuer: 'MiApp 2FA',
            digits: 6,
            period: 30,
            algorithm: Algorithm::Sha1
        );
    }

    /** POST /api/2fa/setup — Genera secreto y QR */
    public function setup(Request $req, Response $res): Response {
        $userId = $req->getAttribute('userId'); // del JWT middleware

        $db   = Database::getInstance();
        $stmt = $db->prepare('SELECT email FROM users WHERE id = ?');
        $stmt->execute([$userId]);
        $user = $stmt->fetch();

        // Generar secreto único Base32 (160 bits)
        $secret = $this->tfa->createSecret(160);

        // Guardar secreto (deshabilitado hasta verificar)
        $upsert = $db->prepare(
            'INSERT INTO user_2fa (user_id, secret, is_enabled)
             VALUES (?, ?, 0)
             ON DUPLICATE KEY UPDATE secret = ?, is_enabled = 0'
        );
        $upsert->execute([$userId, $secret, $secret]);

        // Generar URI otpauth:// para el QR
        $otpUri = $this->tfa->getQRCodeImageAsDataUri(
            $user['email'],
            $secret,
            200  // tamaño del QR en px
        );

        return $this->json($res, [
            'secret'    => $secret,    // mostrar como backup
            'qrCodeUri' => $otpUri      // data:image/png;base64,...
        ]);
    }

    /** POST /api/2fa/verify — Verificar código TOTP */
    public function verify(Request $req, Response $res): Response {
        $body   = $req->getParsedBody();
        $userId = $req->getAttribute('userId');
        $code   = preg_replace('/\D/', '', $body['code'] ?? '');

        $db   = Database::getInstance();
        $stmt = $db->prepare(
            'SELECT secret FROM user_2fa WHERE user_id = ?'
        );
        $stmt->execute([$userId]);
        $record = $stmt->fetch();

        if (!$record)
            return $this->json($res, ['error' => '2FA no configurado'], 404);

        // Verificar con ventana de ±1 período (±30s tolerancia)
        $isValid = $this->tfa->verifyCode(
            $record['secret'],
            $code,
            1   // discrepancy: permite ±1 período (30s)
        );

        if (!$isValid) {
            $this->logAction($db, $userId, '2fa_fail', false);
            return $this->json($res, ['error' => 'Código incorrecto o expirado'], 401);
        }

        // Activar 2FA si es primer uso (setup)
        $db->prepare(
            'UPDATE user_2fa SET is_enabled=1, verified_at=NOW() WHERE user_id=?'
        )->execute([$userId]);

        $this->logAction($db, $userId, '2fa_ok', true);

        return $this->json($res, ['verified' => true]);
    }
}