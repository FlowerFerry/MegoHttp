#ifndef MEGOHTTP_TEST_PROXY_SERVER_FIXTURE_HPP_INCLUDED
#define MEGOHTTP_TEST_PROXY_SERVER_FIXTURE_HPP_INCLUDED

// Shared fixture for tests/proxy_test_server.py. Keeps the child-process and
// READY-banner code in one place; the resolver/proxy tests only choose the mode
// and optional TLS/auth/map arguments.
#include <cstdio>
#include <cstdint>
#include <string>

#include "process_job.hpp"

#if defined(_WIN32)
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

namespace mghttp_test {

class ProxyServerFixture {
public:
    bool start(const std::string& args) {
        std::string cmd = MEGHTTP_PYTHON " \"";
        cmd += MEGOHTTP_TESTS_DIR;
        cmd += "/proxy_test_server.py\" ";
        cmd += args;
        // The proxy also watches this PID so a force-killed test executable
        // cannot leave it orphaned when the Job Object is unavailable.
        cmd += " --parent-pid " + std::to_string(GetCurrentProcessId());
        return spawn(cmd);
    }

    uint16_t port() const noexcept { return port_; }

    ~ProxyServerFixture() { stop(); }

    void stop() {
        if (job_assigned_) {
            job_.terminate();
            pid_ = 0;
        } else if (pid_ > 0) {
            terminate_child(pid_);
            pid_ = 0;
        }
        job_.close();
    }

private:
    bool spawn(const std::string& cmd) {
        SECURITY_ATTRIBUTES sa{};
        sa.nLength = sizeof sa;
        sa.bInheritHandle = TRUE;
        HANDLE rd = nullptr, wr = nullptr;
        if (!CreatePipe(&rd, &wr, &sa, 0)) return false;
        SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0);

        STARTUPINFOA si{};
        si.cb = sizeof si;
        si.dwFlags = STARTF_USESTDHANDLES;
        si.hStdOutput = wr;
        si.hStdError = GetStdHandle(STD_ERROR_HANDLE);
        si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);

        PROCESS_INFORMATION pi{};
        const BOOL ok = spawn_in_job(cmd, si, 0, pi, job_);
        job_assigned_ = job_.assigned();
        CloseHandle(wr);
        if (!ok) {
            CloseHandle(rd);
            return false;
        }
        pid_ = static_cast<unsigned long>(pi.dwProcessId);
        CloseHandle(pi.hProcess);

        std::string banner;
        char buf[256];
        DWORD got = 0;
        const ULONG deadline = GetTickCount() + 15000;
        while (banner.find('\n') == std::string::npos &&
               GetTickCount() < deadline) {
            if (!ReadFile(rd, buf, sizeof buf, &got, nullptr) || got == 0) break;
            banner.append(buf, got);
        }
        CloseHandle(rd);
        return parse_banner(banner);
    }

    bool parse_banner(const std::string& banner) {
        int pid = 0, port = 0;
        const size_t p = banner.find("READY ");
        if (p == std::string::npos) return false;
        if (std::sscanf(banner.c_str() + p, "READY %d %d", &pid, &port) != 2) {
            return false;
        }
        port_ = static_cast<uint16_t>(port);
        return true;
    }

    unsigned long pid_{0};
    ProcessJob job_;
    bool job_assigned_{false};
    uint16_t port_{0};
};

} // namespace mghttp_test

#else // POSIX

#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

namespace mghttp_test {

// POSIX version of the Windows fixture above. popen() gives us the READY
// banner on stdout; the pid in that banner is what stop() kills, because
// pclose() would otherwise wait forever for a server that never exits.
class ProxyServerFixture {
public:
    bool start(const std::string& args) {
        std::string cmd = MEGHTTP_PYTHON " \"";
        cmd += MEGOHTTP_TESTS_DIR;
        cmd += "/proxy_test_server.py\" ";
        cmd += args;
        // The proxy watches this PID, so a force-killed test binary cannot
        // leave it orphaned (no job object on POSIX).
        cmd += " --parent-pid " + std::to_string(::getpid());
        cmd += " 2>&1";

        pipe_ = ::popen(cmd.c_str(), "r");
        if (!pipe_) return false;

        std::string banner;
        char buf[256];
        while (std::fgets(buf, sizeof buf, pipe_)) {
            banner += buf;
            if (banner.find("READY ") != std::string::npos) break;
        }
        if (!parse_banner(banner)) {
            stop();
            return false;
        }
        return port_ != 0;
    }

    uint16_t port() const noexcept { return port_; }

    ~ProxyServerFixture() { stop(); }

    void stop() {
        if (pid_ != 0) {
            terminate_child(pid_);   // SIGKILL: the server never exits on its own
            pid_ = 0;
        }
        if (pipe_) {
            ::pclose(pipe_);         // reaps the killed child
            pipe_ = nullptr;
        }
    }

private:
    bool parse_banner(const std::string& banner) {
        int pid = 0, port = 0;
        const size_t p = banner.find("READY ");
        if (p == std::string::npos) return false;
        if (std::sscanf(banner.c_str() + p, "READY %d %d", &pid, &port) != 2) {
            return false;
        }
        pid_ = static_cast<unsigned long>(pid);
        port_ = static_cast<uint16_t>(port);
        return true;
    }

    FILE* pipe_{nullptr};
    unsigned long pid_{0};
    uint16_t port_{0};
};

} // namespace mghttp_test

#endif // _WIN32

#endif // MEGOHTTP_TEST_PROXY_SERVER_FIXTURE_HPP_INCLUDED
