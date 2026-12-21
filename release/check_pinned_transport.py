"""Native MsQuic/OpenSSL or Schannel checks on private loopback fixtures only."""
import argparse
import os
from pathlib import Path
import socket
import subprocess
import tempfile


def run(arguments, **kwargs):
    result = subprocess.run(list(map(str, arguments)), text=True, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, timeout=40, **kwargs)
    if result.returncode:
        raise RuntimeError(result.stdout[-4000:])
    return result.stdout.strip()


def check(executable):
    with tempfile.TemporaryDirectory(prefix='ll-pinned-') as temporary:
        for mode, host in [('quic', '127.0.0.1'), ('quic', 'localhost'), ('recover', '127.0.0.1'),
                           ('activation', '127.0.0.1'), ('activation-tcp', '127.0.0.1'), ('activation-legacy', '127.0.0.1'),
                           ('wrong-pin', '127.0.0.1'), ('wrong-host', '127.0.0.1'),
                           ('wrong-purpose', '127.0.0.1'), ('expired', '127.0.0.1')]:
            root = Path(temporary)/f'{mode}-{host}'
            root.mkdir()
            san = 'DNS:another.invalid' if mode == 'wrong-host' else 'IP:127.0.0.1,DNS:localhost'
            run(['openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1',
                 '-nodes', '-days', '1', '-subj', '/CN=LanLink private check', '-addext', 'subjectAltName='+san,
                 '-addext', 'basicConstraints=critical,CA:FALSE', '-addext',
                 'extendedKeyUsage='+('clientAuth' if mode == 'wrong-purpose' else 'serverAuth'),
                 '-keyout', root/'key.pem', '-out', root/'cert.pem'])
            if mode == 'expired':
                run(['openssl', 'req', '-new', '-key', root/'key.pem', '-subj', '/CN=LanLink private check', '-out', root/'request.pem'])
                (root/'index').touch()
                (root/'serial').write_text('01\n')
                # OpenSSL ca accepts fixed historical dates; no clock or trust-store changes.
                config = root/'ca.conf'
                path = root.as_posix()
                config.write_text(f'''[ca]
default_ca=fixture
[fixture]
database={path}/index
serial={path}/serial
new_certs_dir={path}
certificate={path}/cert.pem
private_key={path}/key.pem
default_md=sha256
policy=subject
x509_extensions=server
[subject]
commonName=supplied
[server]
subjectAltName=IP:127.0.0.1,DNS:localhost
basicConstraints=critical,CA:FALSE
extendedKeyUsage=serverAuth
''')
                run(['openssl', 'ca', '-config', config, '-selfsign', '-batch', '-startdate', '20200101000000Z',
                     '-enddate', '20200102000000Z', '-in', root/'request.pem', '-out', root/'expired.pem'])
                run(['openssl', 'x509', '-in', root/'expired.pem', '-out', root/'cert.pem'])
            (root/'master.token').write_text('private-loopback-transport-check-secret\n')
            (root/'master.token').chmod(0o600)
            thumbprint = None
            legacy_environment = dict(os.environ)
            if os.name == 'nt':
                # A pwsh 7 parent exports its own module directories. Native
                # Windows PowerShell must load its matching Security/PKI modules.
                legacy_environment['PSModulePath'] = str(Path(os.environ['SystemRoot'])/'System32/WindowsPowerShell/v1.0/Modules')
                run(['openssl', 'pkcs12', '-export', '-out', root/'cert.pfx', '-inkey', root/'key.pem',
                     '-in', root/'cert.pem', '-passout', 'pass:LanLinkFixture'])
                escaped = str(root/'cert.pfx').replace("'", "''")
                thumbprint = run(['powershell.exe', '-NoProfile', '-NonInteractive', '-Command',
                    f"$ErrorActionPreference='Stop';$c=Import-PfxCertificate -FilePath '{escaped}' -CertStoreLocation Cert:\\CurrentUser\\My -Password (ConvertTo-SecureString 'LanLinkFixture' -AsPlainText -Force);$c.Thumbprint"], env=legacy_environment)
                if len(thumbprint) != 40 or not all(c in '0123456789ABCDEFabcdef' for c in thumbprint):
                    raise RuntimeError('Invalid imported fixture certificate thumbprint: '+thumbprint)
            try:
                with socket.socket() as tcp, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
                    tcp.bind(('127.0.0.1', 0))
                    port = tcp.getsockname()[1]
                    udp.bind(('127.0.0.1', port))
                print(run([executable, root, port, mode, host]), flush=True)
            except BaseException:
                log = root/'check.log'
                if log.exists():
                    print(log.read_text(errors='replace')[-5000:])
                raise
            finally:
                if thumbprint:
                    run(['powershell.exe', '-NoProfile', '-NonInteractive', '-Command',
                         f"$ErrorActionPreference='Stop';Remove-Item 'Cert:\\CurrentUser\\My\\{thumbprint}' -DeleteKey -Force"], env=legacy_environment)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('executable', type=Path)
    check(parser.parse_args().executable.resolve())
