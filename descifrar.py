"""Descifra el respaldo del proyecto.

Uso: python3 -I descifrar.py <fichero_con_la_contraseña> <salida.tar.gz> respaldo.enc.00 respaldo.enc.01 ...
Formato: b"SFPBK1\n" + sal (16 bytes) + IV (12 bytes) + AES-256-GCM (texto cifrado y etiqueta de 16 bytes).
Clave: PBKDF2-SHA256, 600000 iteraciones, sobre la contraseña normalizada igual que la app.
"""
import re
import sys
import unicodedata

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

MAGIC = b"SFPBK1\n"


def norm(p):
    return re.sub(r'[^a-z0-9]+', ' ', unicodedata.normalize('NFKD', p).lower()).strip()


def main():
    pwfile, out, parts = sys.argv[1], sys.argv[2], sys.argv[3:]
    blob = b"".join(open(p, 'rb').read() for p in parts)
    if not blob.startswith(MAGIC):
        sys.exit('No es un respaldo SFPBK1')
    n = len(MAGIC)
    salt, iv, ct = blob[n:n + 16], blob[n + 16:n + 28], blob[n + 28:]
    pw = norm(open(pwfile, encoding='utf-8').read())
    key = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=600_000).derive(pw.encode())
    open(out, 'wb').write(AESGCM(key).decrypt(iv, ct, MAGIC))
    print('Descifrado:', out)


if __name__ == '__main__':
    main()
