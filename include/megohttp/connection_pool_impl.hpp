#ifndef MEGOHTTP_CONNECTION_POOL_IMPL_HPP_INCLUDED
#define MEGOHTTP_CONNECTION_POOL_IMPL_HPP_INCLUDED

// Implementation of the connection pool. All of it is inline: the library is
// header-only, so every non-template definition carries `inline`.

#include <megohttp/connection_pool.hpp>
#include <megohttp/format.hpp>

#include <string>

namespace megohttp {

    // ---------------------------------------------------------------------
    // PoolKey
    // ---------------------------------------------------------------------

    inline string PoolKey::describe() const {
        string_builder b;
        detail::sb_append(b, scheme);
        detail::sb_append(b, "://");
        detail::sb_append(b, host);
        detail::sb_append(b, ":");
        detail::sb_append(b, format("{}", port));
        if (!proxy_type.empty()) {
            detail::sb_append(b, " via ");
            detail::sb_append(b, proxy_type);
            detail::sb_append(b, "://");
            detail::sb_append(b, proxy_host);
            detail::sb_append(b, ":");
            detail::sb_append(b, format("{}", proxy_port));
        }
        return b.release();
    }

    inline std::size_t PoolKeyHash::operator()(const PoolKey& k) const noexcept {
        std::size_t h = 1469598103934665603ull;
        auto mix = [&h](std::size_t v) {
            h ^= v;
            h *= 1099511628211ull;
        };
        mix(std::hash<std::string>{}(std::string(k.scheme.data(), k.scheme.size())));
        mix(std::hash<std::string>{}(std::string(k.host.data(), k.host.size())));
        mix(k.port);
        mix(std::hash<std::string>{}(std::string(k.proxy_type.data(), k.proxy_type.size())));
        mix(std::hash<std::string>{}(std::string(k.proxy_host.data(), k.proxy_host.size())));
        mix(k.proxy_port);
        mix(std::hash<std::string>{}(std::string(k.proxy_auth_token.data(), k.proxy_auth_token.size())));
        mix(std::hash<std::string>{}(std::string(k.proxy_tls_token.data(), k.proxy_tls_token.size())));
        mix(std::hash<std::string>{}(std::string(k.tls_ca_token.data(), k.tls_ca_token.size())));
        mix(std::hash<std::string>{}(std::string(k.tls_client_cert_token.data(), k.tls_client_cert_token.size())));
        mix(k.tls_verify_peer ? 1u : 0u);
        return h;
    }

    // ---------------------------------------------------------------------
    // ConnectionPool
    // ---------------------------------------------------------------------

    inline ConnectionPool::ConnectionPool(std::shared_ptr<Executor> executor,
                                          PoolOptions options)
        : executor_(std::move(executor)), options_(options) {}

    // Reserve a slot for the caller to either use an idle connection or open
    // a new one. Returns false when a limit would be exceeded.
    inline bool ConnectionPool::try_reserve(const PoolKey& key) {
        if (options_.max_total_connections != 0) {
            // Idle connections hold slots too: they own a socket and count
            // against the ceiling. Comparing only busy_total_ let a pool sit at
            // max_total_connections in idle connections and still hand out more,
            // so the real limit became max_total_connections + idle.
            // (2026-11-13 code review, defect #7.)
            const size_t total = busy_count() + idle_count();
            if (total >= options_.max_total_connections) return false;
        }
        if (options_.max_connections_per_origin != 0) {
            auto it = busy_per_key_.find(key);
            const size_t in_use = (it == busy_per_key_.end()) ? 0 : it->second;
            size_t idle_for_key = 0;
            auto ii = idle_.find(key);
            if (ii != idle_.end()) idle_for_key = ii->second.size();
            if (in_use + idle_for_key >= options_.max_connections_per_origin) {
                return false;
            }
        }
        ++busy_total_;
        ++busy_per_key_[key];
        return true;
    }

    inline void ConnectionPool::release_slot(const PoolKey& key) {
        auto it = busy_per_key_.find(key);
        if (it != busy_per_key_.end()) {
            if (it->second > 0) --it->second;
            if (it->second == 0) busy_per_key_.erase(it);
            --busy_total_;
        }
        serve_waiters();
    }

    inline void ConnectionPool::acquire(const PoolKey& key, AcquireCallback on_result) {
        acquire_for(key, nullptr, std::move(on_result));
    }

    inline void ConnectionPool::cancel_wait(const void* owner) {
        if (!owner) return;
        auto it = std::find_if(waiters_.begin(), waiters_.end(),
                               [owner](const Waiter& w) { return w.owner == owner; });
        if (it != waiters_.end()) {
            waiters_.erase(it);
            waiting_total_.store(waiters_.size(), std::memory_order_relaxed);
        }
    }

    inline PooledConnection ConnectionPool::take_idle(IdleMap::iterator it) {
        auto conn = std::move(it->second.front());
        it->second.pop_front();
        if (it->second.empty()) idle_.erase(it);
        --idle_total_;
        return conn;
    }

    inline void ConnectionPool::acquire_for(const PoolKey& key, const void* owner,
                                            AcquireCallback on_result) {
        // Preserve eager cleanup (and waiter priority) whenever any stream
        // may have changed state or the earliest possible expiry was reached.
        if (!idle_.empty()) {
            const auto now = executor_->now();
            if (!oldest_stable_idle_ || (options_.idle_timeout != Duration::zero() &&
                                        now - *oldest_stable_idle_ >= options_.idle_timeout)) {
                sweep_idle(now);
            }
        }
        auto it = idle_.find(key);
        while (it != idle_.end() && !it->second.empty()) {
            auto conn = take_idle(it);
            if (conn.usable()) {
                ++conn.generation;
                // The connection moves from idle to busy: increment counters.
                ++busy_total_;
                ++busy_per_key_[key];
                if (on_result) on_result(Result<PooledConnection>{std::move(conn)});
                return;
            }
            // Removing an idle entry already freed its slot; no busy lease ended.
            if (conn.stream) conn.stream->async_close(nullptr);
            it = idle_.find(key);
        }

        // 2. Capacity remains: tell the caller to open a new connection.
        if (try_reserve(key)) {
            if (on_result) {
                on_result(Result<PooledConnection>{Error{
                    ErrorCode::NotFound, ErrorPhase::None,
                    string("no idle connection; open a new one")}});
            }
            return;
        }

        // 3. Neither: queue, bounded by max_waiting.
        if (options_.max_waiting == 0 || waiters_.size() >= options_.max_waiting) {
            if (on_result) {
                on_result(Result<PooledConnection>{Error{
                    ErrorCode::PoolExhausted, ErrorPhase::None,
                    string("connection pool is full and the wait queue is full")}});
            }
            return;
        }
        waiters_.push_back(Waiter{key, std::move(on_result), owner});
        waiting_total_.store(waiters_.size(), std::memory_order_relaxed);
    }

    inline void ConnectionPool::serve_waiters() {
        size_t tried = 0;
        size_t total = waiters_.size();
        while (tried < total && !waiters_.empty()) {
            Waiter w = std::move(waiters_.front());
            waiters_.pop_front();
            waiting_total_.store(waiters_.size(), std::memory_order_relaxed);
            ++tried;

            auto it = idle_.find(w.key);
            if (it != idle_.end() && !it->second.empty()) {
                auto conn = take_idle(it);
                if (conn.usable() && (options_.idle_timeout <= Duration::zero() ||
                    executor_->now() - conn.idle_since < options_.idle_timeout)) {
                    ++conn.generation;
                    ++busy_total_;
                    ++busy_per_key_[w.key];
                    if (w.callback) {
                        w.callback(Result<PooledConnection>{std::move(conn)});
                    }
                    continue;
                }
                // Dead: close and try to give this waiter a new slot.
                if (conn.stream) conn.stream->async_close(nullptr);
                if (try_reserve(w.key)) {
                    if (w.callback) {
                        w.callback(Result<PooledConnection>{Error{
                            ErrorCode::NotFound, ErrorPhase::None,
                            string("no idle connection; open a new one")}});
                    }
                    continue;
                }
                waiters_.push_back(std::move(w));
                waiting_total_.store(waiters_.size(), std::memory_order_relaxed);
                continue;
            }
            if (try_reserve(w.key)) {
                if (w.callback) {
                    w.callback(Result<PooledConnection>{Error{
                        ErrorCode::NotFound, ErrorPhase::None,
                        string("no idle connection; open a new one")}});
                }
                continue;
            }
            waiters_.push_back(std::move(w));
            waiting_total_.store(waiters_.size(), std::memory_order_relaxed);
        }
    }

    inline void ConnectionPool::put(PooledConnection conn, bool finished_cleanly) {
        // A public caller may retain a reference or supply an arbitrary stream.
        put_impl(std::move(conn), finished_cleanly, false);
    }

    inline void ConnectionPool::put_impl(PooledConnection&& conn, bool finished_cleanly,
                                         bool stable_while_idle) {
        const PoolKey key = conn.key;

        if (!finished_cleanly || !conn.usable()) {
            if (conn.stream) conn.stream->async_close(nullptr);
            release_slot(key);
            return;
        }

        const auto now = executor_->now();
        conn.idle_since = now;
        idle_[key].push_back(std::move(conn));
        if (!stable_while_idle) {
            // Stay conservative until the pool drains, without per-stream flags.
            oldest_stable_idle_.reset();
        } else if (idle_count() == 0) {
            oldest_stable_idle_ = now;
        } else if (oldest_stable_idle_) {
            oldest_stable_idle_ = (std::min)(*oldest_stable_idle_, now);
        }
        ++idle_total_;
        release_slot(key);
        arm_idle_timer();
    }

    inline void ConnectionPool::arm_idle_timer() {
        if (idle_timer_ || idle_.empty() || options_.idle_timeout <= Duration::zero()) return;
        auto oldest = (TimePoint::max)();
        for (const auto& kv : idle_) oldest = (std::min)(oldest, kv.second.front().idle_since);
        // Reuse this scan to tighten the conservative bound after a sweep.
        // A delayed timer can cause extra checks but never defer expiry.
        if (oldest_stable_idle_) oldest_stable_idle_ = oldest;
        const auto elapsed = executor_->now() - oldest;
        const auto delay = (std::max)(Duration::zero(), options_.idle_timeout - elapsed);
        timer_token_ = std::make_shared<int>(0);
        std::weak_ptr<int> token = timer_token_;
        idle_timer_ = executor_->schedule_after(delay, [this, token] {
            if (token.expired()) return;
            auto keep_alive = weak_from_this().lock();
            idle_timer_.reset();
            sweep_idle(executor_->now());
            arm_idle_timer();
        });
    }

    inline void ConnectionPool::clear_idle() {
        timer_token_.reset();
        if (idle_timer_) { idle_timer_->cancel(); idle_timer_.reset(); }
        for (auto& kv : idle_) {
            for (auto& c : kv.second) {
                if (c.stream) c.stream->async_close(nullptr);
            }
        }
        idle_.clear();
        idle_total_.store(0, std::memory_order_relaxed);
        oldest_stable_idle_.reset();
        serve_waiters();
    }

    inline size_t ConnectionPool::sweep_idle(std::chrono::steady_clock::time_point now) {
        size_t closed = 0;
        for (auto it = idle_.begin(); it != idle_.end();) {
            auto& dq = it->second;
            for (auto c = dq.begin(); c != dq.end();) {
                const bool too_old =
                    options_.idle_timeout != Duration::zero() &&
                    (now - c->idle_since) >= options_.idle_timeout;
                if (too_old || !c->usable()) {
                    if (c->stream) c->stream->async_close(nullptr);
                    c = dq.erase(c);
                    --idle_total_;
                    ++closed;
                } else {
                    ++c;
                }
            }
            if (dq.empty()) {
                it = idle_.erase(it);
            } else {
                ++it;
            }
        }
        if (closed) serve_waiters();
        return closed;
    }

    inline size_t ConnectionPool::idle_count() const noexcept {
        return idle_total_.load(std::memory_order_relaxed);
    }

    inline size_t ConnectionPool::busy_count() const noexcept {
        return busy_total_.load(std::memory_order_relaxed);
    }

    inline size_t ConnectionPool::waiting_count() const noexcept {
        return waiting_total_.load(std::memory_order_relaxed);
    }

    inline void ConnectionPool::fail_waiters(ErrorCode code, const char* message) {
        std::deque<Waiter> pending = std::move(waiters_);
        waiters_.clear();
        waiting_total_.store(0, std::memory_order_relaxed);
        for (auto& w : pending) {
            if (w.callback) {
                w.callback(Result<PooledConnection>{
                    Error{code, ErrorPhase::None, format("{}", message)}});
            }
        }
    }

} // namespace megohttp

#endif // MEGOHTTP_CONNECTION_POOL_IMPL_HPP_INCLUDED
