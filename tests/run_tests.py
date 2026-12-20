#!/usr/bin/env python3
"""Run every MegoHttp test binary and report pass/fail."""
import json, os, subprocess, sys
TIMEOUT_S = 120


def kill_process_tree(pid):
    if os.name == 'nt':
        subprocess.run(['taskkill', '/F', '/T', '/PID', str(pid)],
                       capture_output=True)

def discover_tests(build_dir):
    if not os.path.isdir(build_dir):
        raise FileNotFoundError(f"missing build directory: {build_dir}")
    info = subprocess.check_output(['ctest', '-C', 'Release', '--show-only=json-v1'],
                                   cwd=build_dir, encoding='utf-8')
    return json.loads(info)['tests']

def run_one(build_dir, test):
    name = test['name']
    command = test.get('command')
    if not command or not os.path.isfile(command[0]):
        return ("MISSING", f"{name}: binary not found")
    props = {p['name']: p['value'] for p in test.get('properties', [])}
    if props.get('DISABLED'):
        return ('SKIPPED', f'{name}: disabled')
    p = subprocess.Popen(command, cwd=props.get('WORKING_DIRECTORY', build_dir),
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        out_b, err_b = p.communicate(timeout=TIMEOUT_S)
    except subprocess.TimeoutExpired:
        kill_process_tree(p.pid)
        try:
            out_b, err_b = p.communicate(timeout=10)
        except subprocess.TimeoutExpired:
            p.kill()
            out_b, err_b = p.communicate()
        return ("TIMEOUT", f"{name}: exceeded {TIMEOUT_S}s")
    out = out_b.decode("utf-8", "replace").strip()
    if err_b:
        out += "\n" + err_b.decode("utf-8", "replace").strip()
    # Catch2 v3 format: "All tests passed" appears when there is at least one
    # assertion. A binary whose cases were all skipped prints "test cases: N |
    # N skipped" and exits with code 4; only exit code 0 counts as PASS here.
    # (CTest maps the same code to "Skipped" via SKIP_RETURN_CODE.)
    if p.returncode == 4 or p.returncode == props.get('SKIP_RETURN_CODE'):
        return ('SKIPPED', f'{name}: all cases skipped')
    if "All tests passed" in out and p.returncode == 0:
        return ("PASS", f"{name}: {out.splitlines()[-1]}")
    if "test cases:" in out and "passed" in out and p.returncode == 0:
        return ("PASS", f"{name}: {out.splitlines()[-1]}")
    if "FAILED:" in out:
        return ("FAIL", f"{name}: {out[-800:]}")
    # test_multi_tu is not a Catch2 binary: it prints [PASS] and checks linkage.
    if "[PASS]" in out and p.returncode == 0:
        return ("PASS", f"{name}: {out.splitlines()[-1]}")
    return ("FAIL", f"{name}: rc={p.returncode}")

def main():
    if len(sys.argv) < 2:
        print("usage: run_tests.py <build-dir> [...]")
        return 2
    overall = 0
    for build_dir in sys.argv[1:]:
        print("")
        print(f"--- {build_dir} ---")
        try:
            tests = discover_tests(build_dir)
            if not tests:
                raise ValueError('no tests registered')
        except (OSError, subprocess.CalledProcessError, ValueError) as exc:
            print(f'  ERROR: {exc}')
            overall += 1
            continue
        bad = 0
        for test in tests:
            status, detail = run_one(build_dir, test)
            print(f"  {status:8s} {detail}")
            if status != "PASS": bad += 1
        overall += bad
        print(f"  => {len(tests)-bad}/{len(tests)} suites passed")
    print("")
    print("ALL SUITES PASSED" if overall == 0 else f"{overall} SUITE(S) FAILED")
    return 0 if overall == 0 else 1

if __name__ == "__main__":
    sys.exit(main())
