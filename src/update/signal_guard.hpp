#pragma once
#ifndef _WIN32
#include <pthread.h>
#include <signal.h>
#include <stdexcept>

namespace lanlink::update::detail {
// OpenSSL's socket BIO may raise SIGPIPE when an HTTPS peer closes during a write.
// Confine that signal to the request thread without changing the app's handlers.
class SignalGuard {
public:
    SignalGuard() {
        sigemptyset(&blocked_);
        sigaddset(&blocked_, SIGPIPE);
        if (pthread_sigmask(SIG_BLOCK, &blocked_, &previous_) != 0)
            throw std::runtime_error("Cannot protect the update request from a closed socket.");
        sigset_t pending;
        if (sigpending(&pending) != 0) {
            pthread_sigmask(SIG_SETMASK, &previous_, nullptr);
            throw std::runtime_error("Cannot inspect update request signals.");
        }
        consume_ = sigismember(&previous_, SIGPIPE) == 0 && sigismember(&pending, SIGPIPE) == 0;
    }
    ~SignalGuard() {
        sigset_t pending;
        if (consume_ && sigpending(&pending) == 0 && sigismember(&pending, SIGPIPE) == 1) {
            int signal = 0;
            static_cast<void>(sigwait(&blocked_, &signal));
        }
        static_cast<void>(pthread_sigmask(SIG_SETMASK, &previous_, nullptr));
    }
    SignalGuard(const SignalGuard&) = delete;
    SignalGuard& operator=(const SignalGuard&) = delete;
private:
    sigset_t blocked_{}, previous_{};
    bool consume_ = false;
};
} // namespace lanlink::update::detail
#endif
