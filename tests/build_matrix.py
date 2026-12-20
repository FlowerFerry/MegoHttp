"""Rebuild every config, then run the full matrix.

run_matrix.py only RUNS existing binaries; a stale build tree silently reports
the previous numbers. This script rebuilds first so a green matrix actually
reflects the current source.
"""
from pathlib import Path
import shlex
import shutil
import os
import subprocess
import sys

# Never hog a shared workstation: a quarter of the logical cores, at least one
# core left free (16 -> 4, 8 -> 2, 6 -> 1).
JOBS = max(1, min((os.cpu_count() or 4) // 4, (os.cpu_count() or 4) - 2))

R = Path(__file__).resolve().parents[1]

CONFIGS = [
    # --- libuv + OpenSSL -----------------------------------------------------
    ('build_msvc', '-G Ninja -DCMAKE_BUILD_TYPE=Release -DMGHTTP_USE_MEMESTRING=ON'),
    ('build_msvc_std', '-G Ninja -DCMAKE_BUILD_TYPE=Release -DMGHTTP_USE_MEMESTRING=OFF'),
    # uvw-off dependency-trimming regressions of the two cells above
    ('build_msvc_no_uvw', '-G Ninja -DCMAKE_BUILD_TYPE=Release -DMGHTTP_USE_UVW=OFF -DMGHTTP_USE_MEMESTRING=ON'),
    ('build_msvc_no_uvw_std', '-G Ninja -DCMAKE_BUILD_TYPE=Release -DMGHTTP_USE_UVW=OFF -DMGHTTP_USE_MEMESTRING=OFF'),
    # --- Asio + OpenSSL ------------------------------------------------------
    ('build_msvc_asio', '-G Ninja -DCMAKE_BUILD_TYPE=Release -DMGHTTP_BACKEND_LIBUV=OFF -DMGHTTP_BACKEND_ASIO=ON -DMGHTTP_USE_UVW=OFF -DMGHTTP_USE_MEMESTRING=ON'),
    ('build_msvc_asio_std', '-G Ninja -DCMAKE_BUILD_TYPE=Release -DMGHTTP_BACKEND_LIBUV=OFF -DMGHTTP_BACKEND_ASIO=ON -DMGHTTP_USE_UVW=OFF -DMGHTTP_USE_MEMESTRING=OFF'),
    # --- libuv + mbedTLS -----------------------------------------------------
    ('build_msvc_mbedtls', '-G "Visual Studio 17 2022" -A x64 -DMGHTTP_TLS_OPENSSL=OFF -DMGHTTP_TLS_MBEDTLS=ON -DMGHTTP_USE_UVW=OFF -DMGHTTP_USE_MEMESTRING=ON'),
    ('build_msvc_mbedtls_std', '-G Ninja -DCMAKE_BUILD_TYPE=Release -DMGHTTP_TLS_OPENSSL=OFF -DMGHTTP_TLS_MBEDTLS=ON -DMGHTTP_USE_UVW=OFF -DMGHTTP_USE_MEMESTRING=OFF'),
    # --- libuv + TLS_NONE ----------------------------------------------------
    ('build_tls_none', '-G "Visual Studio 17 2022" -A x64 -DMGHTTP_TLS_NONE=ON -DMGHTTP_TLS_OPENSSL=OFF -DMGHTTP_TLS_MBEDTLS=OFF -DMGHTTP_USE_UVW=OFF -DMGHTTP_USE_MEMESTRING=OFF -DMGHTTP_ENABLE_DOT=OFF -DMGHTTP_ENABLE_DOH=OFF'),
    ('build_msvc_tls_none_memepp', '-G Ninja -DCMAKE_BUILD_TYPE=Release -DMGHTTP_TLS_NONE=ON -DMGHTTP_TLS_OPENSSL=OFF -DMGHTTP_TLS_MBEDTLS=OFF -DMGHTTP_USE_UVW=OFF -DMGHTTP_USE_MEMESTRING=ON -DMGHTTP_ENABLE_DOT=OFF -DMGHTTP_ENABLE_DOH=OFF'),
    # --- Asio + mbedTLS ------------------------------------------------------
    ('build_msvc_asio_mbedtls', '-G Ninja -DCMAKE_BUILD_TYPE=Release -DMGHTTP_BACKEND_LIBUV=OFF -DMGHTTP_BACKEND_ASIO=ON -DMGHTTP_TLS_OPENSSL=OFF -DMGHTTP_TLS_MBEDTLS=ON -DMGHTTP_USE_UVW=OFF -DMGHTTP_USE_MEMESTRING=ON'),
    ('build_msvc_asio_mbedtls_std', '-G Ninja -DCMAKE_BUILD_TYPE=Release -DMGHTTP_BACKEND_LIBUV=OFF -DMGHTTP_BACKEND_ASIO=ON -DMGHTTP_TLS_OPENSSL=OFF -DMGHTTP_TLS_MBEDTLS=ON -DMGHTTP_USE_UVW=OFF -DMGHTTP_USE_MEMESTRING=OFF'),
    # --- Asio + TLS_NONE -----------------------------------------------------
    ('build_msvc_asio_tls_none', '-G Ninja -DCMAKE_BUILD_TYPE=Release -DMGHTTP_BACKEND_LIBUV=OFF -DMGHTTP_BACKEND_ASIO=ON -DMGHTTP_TLS_NONE=ON -DMGHTTP_TLS_OPENSSL=OFF -DMGHTTP_TLS_MBEDTLS=OFF -DMGHTTP_USE_UVW=OFF -DMGHTTP_USE_MEMESTRING=ON -DMGHTTP_ENABLE_DOT=OFF -DMGHTTP_ENABLE_DOH=OFF'),
    ('build_msvc_asio_tls_none_std', '-G Ninja -DCMAKE_BUILD_TYPE=Release -DMGHTTP_BACKEND_LIBUV=OFF -DMGHTTP_BACKEND_ASIO=ON -DMGHTTP_TLS_NONE=ON -DMGHTTP_TLS_OPENSSL=OFF -DMGHTTP_TLS_MBEDTLS=OFF -DMGHTTP_USE_UVW=OFF -DMGHTTP_USE_MEMESTRING=OFF -DMGHTTP_ENABLE_DOT=OFF -DMGHTTP_ENABLE_DOH=OFF'),
]


def compiler_env():
    vcvars = os.environ.get('MGHTTP_VCVARS')
    if os.name != 'nt' or (not vcvars and shutil.which('cl')):
        return None
    if not vcvars:
        tool = Path(os.environ['ProgramFiles(x86)']) / 'Microsoft Visual Studio/Installer/vswhere.exe'
        path = subprocess.check_output([tool, '-latest', '-products', '*', '-requires',
            'Microsoft.VisualStudio.Component.VC.Tools.x86.x64', '-property', 'installationPath',
            '-utf8'], encoding='utf-8-sig').strip()
        vcvars = Path(path) / 'VC/Auxiliary/Build/vcvars64.bat'
    if not Path(vcvars).is_file():
        sys.exit('Set MGHTTP_VCVARS to vcvars64.bat or use a developer shell')
    output = subprocess.check_output(
        f'cmd /d /u /c call "{vcvars}" >nul && set', encoding='utf-16-le')
    return dict(line.split('=', 1) for line in output.splitlines()
                if '=' in line and not line.startswith('='))


def main():
    only = os.environ.get('MGHTTP_MATRIX_CONFIGS', '').strip()
    wanted = {s.strip() for s in only.split(',')} if only else set(dict(CONFIGS))
    if not wanted <= set(dict(CONFIGS)):
        sys.exit('Unknown configuration: ' + only)
    env = compiler_env()
    for name, extra in CONFIGS:
        if name not in wanted:
            continue
        log = R / f'log_{name}.txt'
        with log.open('wb') as output:
            for args in (['-S', '.', '-B', name, *shlex.split(extra), '-DMGHTTP_BUILD_TESTS=ON'],
                         ['--build', name, '--config', 'Release', f'-j{JOBS}']):
                p = subprocess.run(['cmake', *args], cwd=R, env=env, stdout=output,
                                   stderr=subprocess.STDOUT, timeout=900)
                if p.returncode:
                    sys.exit(f'{name} BUILD FAIL: {log}')
        print(f'{name:24s} build OK', flush=True)
    print('ALL BUILDS OK', flush=True)


if __name__ == '__main__':
    main()
