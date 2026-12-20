#ifndef MEGOHTTP_SSE_SESSION_HPP_INCLUDED
#define MEGOHTTP_SSE_SESSION_HPP_INCLUDED

// ---------------------------------------------------------------------------
// SSE Session: long-lived event stream with automatic reconnection.
//
// Unlike a regular HTTP request, an SSE session persists across connection
// drops. When the server disconnects (or the network fails), the session
// automatically reconnects using the configured ReconnectPolicy, resuming from
// the last received event ID.
//
// The session object is returned immediately and remains valid until either:
//   - The caller calls cancel()
//   - The server sends a terminal event (204, or a non-2xx status)
//   - The reconnect policy exhausts its budget
//   - The executor is shut down
//
// All callbacks fire on the I/O thread. The session object itself is
// thread-safe: cancel() can be called from any thread.
// ---------------------------------------------------------------------------

#include <megohttp/config.hpp>
#include <megohttp/error.hpp>
#include <megohttp/executor.hpp>
#include <megohttp/request.hpp>
#include <megohttp/reconnect.hpp>
#include <megohttp/sse.hpp>
#include <megohttp/string_adapter.hpp>

#include <atomic>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>

#if MEGOHTTP_HAS_SSE

namespace megohttp {

    // Forward declaration
    class Response;

    // -------------------------------------------------------------------------
    // SseSession: a long-lived SSE event stream
    // -------------------------------------------------------------------------
    class SseSession : public std::enable_shared_from_this<SseSession> {
    public:
        using EventCallback = std::function<void(const SseEvent&)>;
        using ErrorCallback = std::function<void(const Error&)>;
        using CompleteCallback = std::function<void()>;
        // Function to submit HTTP requests. The session uses this to avoid
        // circular dependencies with Client.
        using RequestSubmitter =
            std::function<void(Request, std::function<void(Result<Response>)>)>;

        SseSession(std::shared_ptr<Executor> executor,
                   RequestSubmitter submitter,
                   Request request,
                   SseReconnectPolicy reconnect_policy);
        ~SseSession();
        SseSession(const SseSession&) = delete;
        SseSession& operator=(const SseSession&) = delete;

        // Set callbacks. Must be called before start().
        void on_event(EventCallback cb);
        void on_error(ErrorCallback cb);
        void on_complete(CompleteCallback cb);

        // Start the session. Fires on_event for each event, on_error on fatal
        // errors, and on_complete when the session terminates (either normally
        // or after exhausting the reconnect budget).
        void start();

        // Cancel the session. Idempotent. After cancel(), no further callbacks
        // will fire.
        void cancel();

        // Pause/resume event delivery. pause_receive() can be called from the
        // event callback or any other thread; delivery stops at the next line
        // boundary and socket reads stop. resume_receive() replays the bytes
        // retained by the parser before allowing more reads.
        void pause_receive();
        void resume_receive();
        bool is_receive_paused() const noexcept;

        // Query state.
        bool is_active() const;
        bool is_cancelled() const;

        // The last event ID received. Used for reconnection.
        std::optional<string> last_event_id() const;

        // Internal: called by parser bridge to deliver events
        void deliver_event(const SseEvent& event);

    private:
        friend class Client;
        // A session can also be constructed on the stack. Only this state
        // needs shared ownership while a submitter or timer is calling back.
        struct State : std::enable_shared_from_this<State> {
            State(std::shared_ptr<Executor>, RequestSubmitter, Request, SseReconnectPolicy);
            void start();
            void cancel();
            void deliver_event(const SseEvent& event);
            void attempt_connection();
            void request_finished(Result<Response> result);
            void schedule_reconnect(const Error& err);
            void terminate(const Error& err);
            void terminate();

            std::shared_ptr<Executor> executor_;
            // The public submitter predates physical cancellation. Client also
            // receives the token published before each (possibly inline) submit.
            std::function<void(Request, std::function<void(Result<Response>)>, CancelHandle)> submitter_;
            CancelHandle current_;
            std::shared_ptr<Timer> reconnect_timer_;
            Request request_;
            SseReconnectPolicy reconnect_policy_;

            // Callbacks
            EventCallback event_cb_;
            ErrorCallback error_cb_;
            CompleteCallback complete_cb_;

            // State
            std::atomic<bool> active_{false};
            std::atomic<bool> cancelled_{false};
            std::optional<string> last_event_id_;
            // The last server-suggested retry: field, in milliseconds.
            std::optional<int> event_retry_;
            size_t reconnect_attempts_{0};
            TimePoint session_start_;

            // Backpressure for the current physical connection. The Request carries
            // it into the Client's SSE path.
            std::shared_ptr<Request::BodySinkFlow> flow_;

            // Synchronization
            mutable std::mutex mutex_;
        };
        std::shared_ptr<State> state_;
    };

} // namespace megohttp

#include <megohttp/sse_session_impl.hpp>

#endif // MEGOHTTP_HAS_SSE

#endif // MEGOHTTP_SSE_SESSION_HPP_INCLUDED
